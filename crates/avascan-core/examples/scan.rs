//! Headless scan for development: `cargo run --example scan -- [interface] [seconds] [device]`
//! prints the row count of every table, the devices, the activity log, and the
//! packets recorded for the device at the IPv4 address `device`, if one is given.

use avascan_core::{Engine, ScanOptions};
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let engine = Engine::new();
    let interfaces = engine.interfaces();
    let name = args
        .next()
        .or_else(|| interfaces.first().map(|i| i.name.clone()))
        .expect("no network interface");
    let seconds = args.next().and_then(|s| s.parse().ok()).unwrap_or(15);
    let device = args
        .next()
        .map(|ip| ip.parse().expect("not an IPv4 address"));

    engine
        .start(&name, ScanOptions::default())
        .expect("failed to start scan");
    engine.analyze(device);
    std::thread::sleep(Duration::from_secs(seconds));
    let snapshot = engine.snapshot();
    let packets = engine.packets(&Default::default());
    engine.stop();

    println!("capture: {}", snapshot.capture_status);
    for table in &snapshot.tables {
        println!("{:<16} {:>5} rows", table.title, table.rows.len());
    }
    if let Some(hosts) = snapshot.tables.iter().find(|t| t.id == "hosts") {
        for row in &hosts.rows {
            println!("  {}", row.cells.join(" | "));
        }
    }
    if let Some(events) = snapshot.tables.iter().find(|t| t.id == "events") {
        for row in events.rows.iter().rev() {
            println!("  {}", row.cells[1..].join("  "));
        }
    }
    for row in &packets.rows {
        println!(
            "{:>5} {:>10.6} {:<15} {:<15} {:<12} {} {}",
            row.id,
            row.time,
            row.source,
            row.destination,
            row.protocol,
            row.info,
            row.problems.join("; ")
        );
    }
}
