//! IEEE 1722.1 AVDECC Discovery Protocol (ADP): AVB and Milan entities
//! announcing themselves on the link.

use crate::util::hex_colon;

/// An ADP announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    pub entity_id: String,
    pub entity_model_id: String,
    pub departing: bool,
}

/// Parses an ADP message (the AVTP payload after the ethertype).
pub fn parse(buf: &[u8]) -> Option<Advertisement> {
    if *buf.first()? != super::frame::ADP_SUBTYPE || buf.len() < 20 {
        return None;
    }
    let message_type = buf[1] & 0x0f;
    if message_type > 1 {
        return None; // ENTITY_DISCOVER requests carry no entity.
    }
    Some(Advertisement {
        entity_id: hex_colon(&buf[4..12]),
        entity_model_id: hex_colon(&buf[12..20]),
        departing: message_type == 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_entity_available() {
        let mut p = vec![0u8; 68];
        p[0] = 0xfa;
        p[4..12].copy_from_slice(&[0, 0x1b, 0x92, 0xff, 0xfe, 1, 2, 3]);
        let adv = parse(&p).unwrap();
        assert_eq!(adv.entity_id, "00:1b:92:ff:fe:01:02:03");
        assert!(!adv.departing);
        p[1] = 2;
        assert!(parse(&p).is_none());
    }
}
