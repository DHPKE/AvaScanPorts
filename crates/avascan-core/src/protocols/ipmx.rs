//! The RTCP sender reports of IPMX streams (VSF TR-10-1): they carry an info
//! block that plain ST 2110 and AES67 senders do not have.

use crate::util::{be16, c_string};

const SENDER_REPORT: u8 = 200;
/// The RTCP header, the SSRC and the sender info.
const REPORT_LEN: usize = 28;
/// The length of each reception report, which come before the info block.
const RECEPTION_LEN: usize = 24;
/// Marks the info block; the letters `X1`.
const TAG: u16 = 0x5831;
const BLOCK_HEADER: usize = 8;
const CLOCK_LEN: usize = 64;

/// The reference clock an IPMX sender report names, written as in SDP.
/// `None` if the payload is no such report.
pub fn reference_clock(payload: &[u8]) -> Option<String> {
    let (&flags, &kind) = (payload.first()?, payload.get(1)?);
    if flags >> 6 != 2 || kind != SENDER_REPORT {
        return None;
    }
    let block = REPORT_LEN + usize::from(flags & 0x1f) * RECEPTION_LEN;
    let clock = block + BLOCK_HEADER;
    if be16(payload, block)? != TAG || payload.len() < clock + CLOCK_LEN {
        return None;
    }
    Some(c_string(payload, clock, CLOCK_LEN))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sender_report(clock: &str) -> Vec<u8> {
        let mut report = vec![0; REPORT_LEN + BLOCK_HEADER + CLOCK_LEN + 12];
        report[..2].copy_from_slice(&[0x80, SENDER_REPORT]);
        report[REPORT_LEN..REPORT_LEN + 2].copy_from_slice(&TAG.to_be_bytes());
        let start = REPORT_LEN + BLOCK_HEADER;
        report[start..start + clock.len()].copy_from_slice(clock.as_bytes());
        report
    }

    #[test]
    fn reads_the_info_block() {
        let clock = "localmac=00-20-FC-32-2F-40";
        let mut report = sender_report(clock);
        assert_eq!(reference_clock(&report).as_deref(), Some(clock));
        report[REPORT_LEN] = 0; // An ordinary report with something else after it.
        assert_eq!(reference_clock(&report), None);
        assert_eq!(reference_clock(&report[..REPORT_LEN]), None);
    }
}
