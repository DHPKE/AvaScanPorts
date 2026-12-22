//! Vendor-specific protocols of AV and lighting equipment, recognised by
//! their well-known ports. Each one gets its own section in the interface.

use std::ops::RangeInclusive;

/// A vendor protocol and the ports that identify it.
#[derive(Debug)]
pub struct VendorProtocol {
    /// Table id in the user interface.
    pub id: &'static str,
    pub name: &'static str,
    pub udp: Option<RangeInclusive<u16>>,
    pub tcp: &'static [u16],
    /// The UDP ports are also common ephemeral ports, so only traffic to a
    /// broadcast or multicast address counts.
    pub broadcast_only: bool,
}

const fn protocol(
    id: &'static str,
    name: &'static str,
    udp: Option<RangeInclusive<u16>>,
    tcp: &'static [u16],
) -> VendorProtocol {
    VendorProtocol {
        id,
        name,
        udp,
        tcp,
        broadcast_only: false,
    }
}

/// QSC Q-SYS: discovery (QDP) on Q-LAN and the QRC control protocol.
pub const QSYS: VendorProtocol = protocol("vendor-qsys", "Q-SYS Q-LAN", Some(2467..=2467), &[1710]);
/// IEEE 1722.1 device discovery, found by EtherType rather than by port.
pub const AVDECC: VendorProtocol = protocol("vendor-avdecc", "AVDECC (AVB / Milan)", None, &[]);

/// Every vendor protocol, in sidebar order.
pub const ALL: &[VendorProtocol] = &[
    QSYS,
    AVDECC,
    protocol(
        "vendor-hiqnet",
        "HiQnet (Harman)",
        Some(3804..=3804),
        &[3804],
    ),
    protocol(
        "vendor-livewire",
        "Livewire+ (Axia)",
        Some(4001..=4001),
        &[],
    ),
    protocol(
        "vendor-kinet",
        "KiNET (Color Kinetics)",
        Some(6038..=6038),
        &[],
    ),
    VendorProtocol {
        broadcast_only: true,
        ..protocol("vendor-prodjlink", "Pro DJ Link", Some(50000..=50002), &[])
    },
    VendorProtocol {
        broadcast_only: true,
        ..protocol("vendor-tcnet", "TCNet", Some(60000..=60002), &[])
    },
    VendorProtocol {
        broadcast_only: true,
        ..protocol(
            "vendor-crestron",
            "Crestron CIP",
            Some(41794..=41794),
            &[41794],
        )
    },
    protocol("vendor-amx", "AMX ICSP", None, &[1319]),
    protocol("vendor-shure", "Shure Control", None, &[2202]),
    protocol("vendor-bose", "Bose ControlSpace", None, &[10055]),
    protocol("vendor-dlive", "Allen & Heath dLive", None, &[51325]),
    protocol("vendor-yamaha", "Yamaha RCP", None, &[49280]),
    // Display and production computers.
    protocol("vendor-watchout", "WATCHOUT", None, &[3039, 3040]),
    protocol("vendor-qlab", "QLab", None, &[53000]),
    protocol(
        "vendor-streamdeck",
        "Stream Deck Network Dock",
        None,
        &[5343],
    ),
];

/// The vendor protocol using UDP `port`.
pub fn udp(port: u16) -> Option<&'static VendorProtocol> {
    ALL.iter().find(|p| p.udp.iter().any(|r| r.contains(&port)))
}

/// The vendor protocol using TCP `port`.
pub fn tcp(port: u16) -> Option<&'static VendorProtocol> {
    ALL.iter().find(|p| p.tcp.contains(&port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_ports_are_unique() {
        for (i, a) in ALL.iter().enumerate() {
            for b in &ALL[i + 1..] {
                assert_ne!(a.id, b.id);
                assert!(a.tcp.iter().all(|p| !b.tcp.contains(p)));
                assert!(a.udp.iter().all(|r| udp(*r.start()).unwrap().id == a.id));
            }
        }
        assert_eq!(tcp(1710).unwrap().name, QSYS.name);
    }
}
