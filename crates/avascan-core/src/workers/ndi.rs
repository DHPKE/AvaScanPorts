//! Lists NDI® sources with NDI's own library where it is installed. Besides
//! those on mDNS it knows the sources of the Discovery Servers and of other
//! networks set in NDI Access Manager.

use super::Ctx;
use crate::inventory::State;
use crate::limits::{self, Capped};
use crate::records::VideoSource;
use crate::tools::preview::NdiFinder;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_secs(3);
/// Until the library knows the sources an earlier scan found.
const FIRST_ANSWERS: Duration = Duration::from_secs(30);
const PREFIX: &str = "ndi-library/";

pub fn run(ctx: Ctx) {
    // Without the library mDNS alone has to do, which is no fault.
    let Some(finder) = NdiFinder::new() else {
        return;
    };
    let start = Instant::now();
    while ctx.running() {
        let sources = finder.sources();
        let started = Instant::now();
        let mut state = ctx.inventory.lock();
        if !ctx.running() {
            return;
        }
        list(&mut state, sources);
        if start.elapsed() > FIRST_ANSWERS {
            let is_listed =
                |key: &String, s: &VideoSource| !key.starts_with(PREFIX) || s.last_seen >= started;
            state.video.retain(|key, s| is_listed(key, s));
        }
        drop(state);
        ctx.sleep(INTERVAL);
    }
}

fn list(state: &mut State, sources: Vec<(String, Option<SocketAddrV4>)>) {
    for (full_name, address) in sources {
        let key = format!("{PREFIX}{}", limits::text(full_name.as_str()));
        if !state.video.admits(&key) {
            continue; // others can be listed already
        }
        let (machine, name) = super::mdns::parse_video_name(&limits::text(full_name));
        state.list_video(
            key,
            VideoSource {
                protocol: "NDI",
                name,
                machine,
                ip: address.map(|a| *a.ip()),
                port: address.map_or(0, |a| a.port()),
                last_seen: Instant::now(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshes_listed_sources_when_the_table_is_full() {
        let mut state = State::default();
        list(&mut state, vec![("PC (B)".into(), None)]);
        let source = state.video.values().next().unwrap().clone();
        for number in 1..limits::MAX_RECORDS {
            state.video.insert(number.to_string(), source.clone());
        }
        let started = Instant::now();
        list(
            &mut state,
            vec![("PC (A)".into(), None), ("PC (B)".into(), None)],
        );
        assert!(!state.video.contains_key("ndi-library/PC (A)"));
        assert!(state.video["ndi-library/PC (B)"].last_seen >= started);
    }
}
