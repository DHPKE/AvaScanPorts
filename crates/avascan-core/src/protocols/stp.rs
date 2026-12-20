//! Spanning Tree BPDUs (IEEE 802.1D STP, 802.1w RSTP, 802.1s MSTP).

use crate::util::{be16, hex_colon};

/// Destination MAC of IEEE spanning tree BPDUs.
pub const BRIDGE_GROUP: [u8; 6] = [0x01, 0x80, 0xc2, 0, 0, 0];
const LLC_STP: [u8; 3] = [0x42, 0x42, 0x03];
const TOPOLOGY_CHANGE_NOTIFICATION: u8 = 0x80;
const TOPOLOGY_CHANGE_FLAG: u8 = 0x01;

/// What a BPDU says about the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bpdu {
    /// Root bridge as "priority · MAC"; absent in topology change notifications.
    pub root: Option<String>,
    pub topology_change: bool,
}

/// Parses the LLC payload of a frame sent to [`BRIDGE_GROUP`].
pub fn parse(payload: &[u8]) -> Option<Bpdu> {
    let bpdu = payload.strip_prefix(&LLC_STP)?;
    if be16(bpdu, 0)? != 0 {
        return None;
    }
    let kind = *bpdu.get(3)?;
    if kind == TOPOLOGY_CHANGE_NOTIFICATION {
        return Some(Bpdu {
            root: None,
            topology_change: true,
        });
    }
    let flags = *bpdu.get(4)?;
    let priority = be16(bpdu, 5)? & 0xf000;
    let mac = bpdu.get(7..13)?;
    Some(Bpdu {
        root: Some(format!("{priority} · {}", hex_colon(mac))),
        topology_change: flags & TOPOLOGY_CHANGE_FLAG != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_root_and_topology_change() {
        let mut payload = LLC_STP.to_vec();
        payload.extend_from_slice(&[0, 0, 2, 2, 0x3d, 0x80, 0x01, 0, 0x1d, 0xc1, 0, 0, 1]);
        let bpdu = parse(&payload).unwrap();
        assert_eq!(bpdu.root.as_deref(), Some("32768 · 00:1d:c1:00:00:01"));
        assert!(bpdu.topology_change);

        let tcn = [0x42, 0x42, 0x03, 0, 0, 0, 0x80];
        assert_eq!(parse(&tcn).unwrap().root, None);
    }
}
