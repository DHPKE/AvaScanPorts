//! Checks the streams the user saved, over and over while a scan runs.

use super::Ctx;
use crate::limits::CappedSet;
use crate::tools::stream;
use std::net::IpAddr;
use std::time::Duration;

const PARALLEL: usize = 8;

pub fn run(ctx: Ctx) {
    let saved = &ctx.inventory.saved_streams;
    loop {
        for batch in saved.due().chunks(PARALLEL) {
            if !ctx.running() {
                return;
            }
            std::thread::scope(|scope| {
                for saved_stream in batch {
                    let ctx = &ctx;
                    scope.spawn(move || {
                        let server = stream::server(&saved_stream.address);
                        if let Some(IpAddr::V4(server)) = server {
                            let check = (saved_stream.protocol, server, ctx.iface.ipv4);
                            ctx.inventory.lock().own_checks.insert_capped(check);
                        }
                        let news = saved.check(saved_stream);
                        let (protocol, address) = (saved_stream.protocol, &saved_stream.address);
                        match news {
                            Some(true) => ctx
                                .inventory
                                .log("Info", format!("{protocol} stream {address} is online")),
                            Some(false) => ctx
                                .inventory
                                .log("Warning", format!("{protocol} stream {address} is offline")),
                            None => {}
                        }
                    });
                }
            });
        }
        if !ctx.sleep(Duration::from_secs(1)) {
            return;
        }
    }
}
