//! The iPerf3 server: TCP tests, upload (`iperf3 -c`) and download
//! (`iperf3 -c … -R`), with any number of parallel streams.

use super::{
    megabytes, rate, read_exact, read_json, read_until, results, timed_out, transfer, write_json,
    Stats, ACCESS_DENIED, COOKIE_LEN, CREATE_STREAMS, DEFAULT_BLOCK, DISPLAY_RESULTS,
    EXCHANGE_RESULTS, IPERF_DONE, MAX_BLOCK, MAX_BUFFERS, MAX_STREAMS, PARAM_EXCHANGE, POLL,
    STEP_TIMEOUT, TEST_END, TEST_RUNNING, TEST_START,
};
use crate::tools::{Ctx, Runner, ToolConfig};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    listener.set_nonblocking(true)?;
    Ok(Box::new(move |ctx| {
        while ctx.running() {
            match listener.accept() {
                Ok((control, peer)) => {
                    if let Err(e) = run_test(&ctx, &listener, control, peer) {
                        ctx.error_at(&peer, format!("test failed: {e}"));
                    }
                }
                Err(_) => ctx.idle(),
            }
        }
    }))
}

/// Test parameters sent by the client.
struct Params {
    streams: usize,
    reverse: bool,
    block: usize,
}

fn run_test(
    ctx: &Ctx,
    listener: &TcpListener,
    mut control: TcpStream,
    peer: SocketAddr,
) -> io::Result<()> {
    control.set_nonblocking(false)?;
    control.set_read_timeout(Some(POLL))?;
    control.set_write_timeout(Some(STEP_TIMEOUT))?;
    let mut cookie = [0u8; COOKIE_LEN];
    read_exact(ctx, &mut control, &mut cookie)?;

    control.write_all(&[PARAM_EXCHANGE])?;
    let params = read_json(ctx, &mut control)?;
    let Some(params) = parse_params(&params) else {
        ctx.info_at(&peer, "Only TCP tests are supported (no -u or --bidir)");
        return control.write_all(&[ACCESS_DENIED]);
    };
    ctx.peer_joined(&peer);
    let direction = if params.reverse {
        "download (-R)"
    } else {
        "upload"
    };
    ctx.info_at(
        &peer,
        format!("{direction} test with {} stream(s)", params.streams),
    );

    control.write_all(&[CREATE_STREAMS])?;
    let streams = accept_streams(ctx, listener, &cookie, params.streams)?;

    let done = Arc::new(AtomicBool::new(false));
    let counters: Vec<Arc<AtomicU64>> = streams.iter().map(|_| Arc::default()).collect();
    let started = Instant::now();
    control.write_all(&[TEST_START, TEST_RUNNING])?;
    let workers: Vec<_> = streams
        .into_iter()
        .zip(&counters)
        .map(|(stream, bytes)| {
            let block = params.block.min(MAX_BUFFERS / params.streams);
            let (done, bytes) = (done.clone(), bytes.clone());
            thread::spawn(move || transfer(stream, params.reverse, block, &done, &bytes))
        })
        .collect();

    // The client ends the test; stop early if the user stops the server.
    let mut state = [0u8; 1];
    let ended = loop {
        match control.read(&mut state) {
            Ok(1) if state[0] == TEST_END => break Ok(()),
            Ok(0) => break Ok(()),
            Ok(_) => {}
            Err(e) if timed_out(&e) => {}
            Err(e) => break Err(e),
        }
        if !ctx.running() {
            break Ok(());
        }
    };
    let seconds = started.elapsed().as_secs_f64();
    done.store(true, Ordering::Relaxed);
    for worker in workers {
        let _ = worker.join();
    }
    ended?;
    let total: u64 = counters.iter().map(|c| c.load(Ordering::Relaxed)).sum();
    ctx.info_at(
        &peer,
        format!(
            "{} in {seconds:.1} s = {:.1} Mbit/s",
            megabytes(total),
            rate(total, seconds)
        ),
    );

    control.write_all(&[EXCHANGE_RESULTS])?;
    read_json(ctx, &mut control)?; // The client's own results.
    let stats: Vec<Stats> = counters
        .iter()
        .map(|c| Stats {
            bytes: c.load(Ordering::Relaxed),
            ..Stats::default()
        })
        .collect();
    write_json(&mut control, &results(&stats, seconds))?;
    control.write_all(&[DISPLAY_RESULTS])?;
    let _ = read_exact(ctx, &mut control, &mut state); // IPERF_DONE
    if state[0] != IPERF_DONE {
        ctx.info_at(&peer, "Client left without IPERF_DONE");
    }
    ctx.peer_left(&peer);
    Ok(())
}

fn parse_params(params: &Value) -> Option<Params> {
    let flag = |name: &str| params.get(name).and_then(Value::as_bool).unwrap_or(false);
    if flag("udp") || flag("bidirectional") || flag("sctp") {
        return None;
    }
    Some(Params {
        streams: params
            .get("parallel")
            .and_then(Value::as_u64)
            .map_or(1, |n| n.clamp(1, MAX_STREAMS as u64) as usize),
        reverse: flag("reverse"),
        block: params
            .get("len")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_BLOCK, |n| n.clamp(1, MAX_BLOCK as u64) as usize),
    })
}

/// Waits for the client's data connections, which repeat the test's cookie.
fn accept_streams(
    ctx: &Ctx,
    listener: &TcpListener,
    cookie: &[u8],
    count: usize,
) -> io::Result<Vec<TcpStream>> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    let mut streams = Vec::with_capacity(count);
    while streams.len() < count {
        if Instant::now() >= deadline || !ctx.running() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "data streams did not connect",
            ));
        }
        let Ok((mut stream, _)) = listener.accept() else {
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(POLL))?;
        let mut theirs = [0u8; COOKIE_LEN];
        if read_until(ctx, &mut stream, &mut theirs, deadline).is_ok() && theirs == cookie {
            streams.push(stream);
        }
    }
    Ok(streams)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refuses_udp_tests() {
        assert!(parse_params(&json!({"udp": true})).is_none());
        let p = parse_params(&json!({"tcp": true, "parallel": 4, "reverse": true})).unwrap();
        assert_eq!((p.streams, p.reverse), (4, true));
    }
}
