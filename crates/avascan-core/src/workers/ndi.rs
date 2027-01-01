//! Lists NDI® sources with NDI's own library where it is installed. Besides
//! those on mDNS it knows the sources of the Discovery Servers and of other
//! networks set in NDI Access Manager.

use super::Ctx;
use crate::limits::{self, Capped};
use crate::records::VideoSource;
use crate::tools::preview::NdiFinder;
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
        for (full_name, address) in sources {
            let key = format!("{PREFIX}{}", limits::text(full_name.as_str()));
            if !state.video.admits(&key) {
                break;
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
        if start.elapsed() > FIRST_ANSWERS {
            let is_listed =
                |key: &String, s: &VideoSource| !key.starts_with(PREFIX) || s.last_seen >= started;
            state.video.retain(|key, s| is_listed(key, s));
        }
        drop(state);
        ctx.sleep(INTERVAL);
    }
}
