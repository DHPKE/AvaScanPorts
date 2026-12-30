//! ONVIF discovery: network cameras answer a WS-Discovery search with a list
//! of scopes, which hold their name and model.

use percent_encoding::percent_decode_str;
use std::net::Ipv4Addr;

pub const PORT: u16 = 3702;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Asks every camera to answer. Devices ignore a repeated `id`.
pub fn search(id: u128) -> String {
    let digits = format!("{id:032x}");
    let uuid = [
        &digits[..8],
        &digits[8..12],
        &digits[12..16],
        &digits[16..20],
        &digits[20..],
    ]
    .join("-");
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" \
         xmlns:a=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
         xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" \
         xmlns:n=\"http://www.onvif.org/ver10/network/wsdl\">\
         <s:Header><a:MessageID>uuid:{uuid}</a:MessageID>\
         <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>\
         <a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header>\
         <s:Body><d:Probe><d:Types>n:NetworkVideoTransmitter</d:Types></d:Probe></s:Body>\
         </s:Envelope>"
    )
}

/// The names in an answer, best last: the camera's model, then its name.
pub fn names(answer: &str) -> impl Iterator<Item = String> + '_ {
    ["hardware", "name"]
        .into_iter()
        .filter_map(|kind| scope(answer, kind))
}

fn scope(answer: &str, kind: &str) -> Option<String> {
    let prefix = format!("onvif://www.onvif.org/{kind}/");
    let (_, value) = answer.split_once(&prefix)?;
    let value = value
        .split(|c: char| c.is_whitespace() || c == '<')
        .next()?;
    Some(percent_decode_str(value).decode_utf8_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_names_from_the_scopes() {
        let answer = "<d:Scopes>onvif://www.onvif.org/type/ptz \
                      onvif://www.onvif.org/name/Stage%20Left \
                      onvif://www.onvif.org/hardware/AW-UE100</d:Scopes>";
        assert_eq!(
            names(answer).collect::<Vec<_>>(),
            ["AW-UE100", "Stage Left"]
        );
        assert_eq!(names("<d:Scopes/>").count(), 0);
    }

    #[test]
    fn numbers_each_search() {
        let id = "uuid:00000000-0000-0000-0000-0000000000ff<";
        assert!(search(0xff).contains(id));
    }
}
