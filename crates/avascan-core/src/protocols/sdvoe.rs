//! SDVoE (BlueRiver) devices: how their traffic is recognised, and the JSON
//! replies of the SDVoE API that control servers offer.

use crate::limits;
use crate::util::join;
use serde_json::Value;
use std::net::Ipv4Addr;

/// UDP port on which devices announce themselves to their control server.
pub const PORT: u16 = 6969;
/// The group announcements go to where they are not broadcast.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(225, 225, 225, 225);

/// What a device does in an SDVoE system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Role {
    /// Takes part in the discovery, which devices and control servers both do.
    #[default]
    Unknown,
    Encoder,
    Decoder,
    Transceiver,
    Server,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Self::Unknown => "",
            Self::Encoder => "Encoder",
            Self::Decoder => "Decoder",
            Self::Transceiver => "Transceiver",
            Self::Server => "Server",
        }
    }

    /// The role of the members of a multicast group that is reserved for all
    /// encoders or all decoders.
    pub fn of_member(group: Ipv4Addr) -> Option<Self> {
        match group.octets() {
            [224, 1, 1, 253] => Some(Self::Encoder),
            [224, 1, 1, 254] => Some(Self::Decoder),
            _ => None,
        }
    }
}

/// A device as its control server describes it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    pub mac: [u8; 6],
    pub name: String,
    pub role: Role,
    pub chipset: String,
    pub firmware: String,
    pub active: bool,
    /// The streams it sends, with their addresses.
    pub streams: String,
}

/// The devices in the `result` of a reply.
pub fn devices(result: &Value) -> Vec<Device> {
    let listed = result["devices"].as_array().into_iter().flatten();
    listed.filter_map(device).collect()
}

fn device(value: &Value) -> Option<Device> {
    let text = |value: &Value| limits::text(value.as_str().unwrap_or_default());
    let identity = &value["identity"];
    let is = |role: &str| identity[role].as_bool().unwrap_or_default();
    let names = [
        &value["device_name"],
        &value["configuration"]["device_name"],
    ];
    let streams = value["streams"].as_array().into_iter().flatten();
    Some(Device {
        mac: mac(value["device_id"].as_str()?)?,
        name: names
            .map(text)
            .into_iter()
            .find(|n| !n.is_empty())
            .unwrap_or_default(),
        role: match (is("is_transmitter"), is("is_receiver")) {
            (true, true) => Role::Transceiver,
            (true, false) => Role::Encoder,
            (false, true) => Role::Decoder,
            (false, false) => Role::Unknown,
        },
        chipset: text(&identity["chipset_type"]),
        firmware: text(&identity["firmware_version"]),
        active: value["status"]["active"].as_bool().unwrap_or_default(),
        streams: limits::text(join(streams.filter_map(stream))),
    })
}

/// A stream being sent, such as `HDMI 224.1.1.9`.
fn stream(value: &Value) -> Option<String> {
    let address = value["configuration"]["address"].as_str()?;
    let streaming = value["status"]["state"] == "STREAMING";
    streaming.then(|| format!("{} {address}", value["type"].as_str().unwrap_or_default()))
}

/// Device ids are MAC addresses without separators.
fn mac(id: &str) -> Option<[u8; 6]> {
    let digits = u64::from_str_radix(id, 16)
        .ok()
        .filter(|_| id.len() == 12)?;
    digits.to_be_bytes()[2..].try_into().ok()
}

/// Takes the first complete JSON object out of `received`, with anything before it.
pub fn take_reply(received: &mut Vec<u8>) -> Option<Value> {
    loop {
        let start = received.iter().position(|&b| b == b'{')?;
        let mut replies = serde_json::Deserializer::from_slice(&received[start..]).into_iter();
        match replies.next()? {
            Ok(reply) => {
                let end = start + replies.byte_offset();
                received.drain(..end);
                return Some(reply);
            }
            Err(e) if e.is_eof() => return None,
            Err(_) => drop(received.drain(..=start)), // Not the start of a reply.
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_devices() {
        let result = json!({ "devices": [
            {
                "device_id": "6cdffb011b0f",
                "device_name": "Camera 1",
                "identity": {
                    "chipset_type": "AVP2000", "firmware_version": "2.3.0.1",
                    "is_receiver": false, "is_transmitter": true,
                },
                "status": { "active": true },
                "streams": [
                    { "type": "HDMI", "configuration": { "address": "224.1.1.9" },
                      "status": { "state": "STREAMING" } },
                    { "type": "RS232", "configuration": { "address": "0.0.0.0" },
                      "status": { "state": "STOPPED" } },
                ],
            },
            { "device_id": "not a MAC", "device_name": "x" },
        ]});
        let expected = Device {
            mac: [0x6c, 0xdf, 0xfb, 0x01, 0x1b, 0x0f],
            name: "Camera 1".into(),
            role: Role::Encoder,
            chipset: "AVP2000".into(),
            firmware: "2.3.0.1".into(),
            active: true,
            streams: "HDMI 224.1.1.9".into(),
        };
        assert_eq!(devices(&result), [expected]);
    }

    #[test]
    fn splits_replies() {
        let mut received = b"{oops}\r\n{\"a\": {\"b\": 1}}\r\n{\"c\"".to_vec();
        assert_eq!(take_reply(&mut received), Some(json!({"a": {"b": 1}})));
        assert_eq!(take_reply(&mut received), None);
        received.extend(b": 2}");
        assert_eq!(take_reply(&mut received), Some(json!({"c": 2})));
    }
}
