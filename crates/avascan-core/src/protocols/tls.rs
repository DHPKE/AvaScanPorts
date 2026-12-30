//! The start of a TLS handshake up to TLS 1.2, in which the server shows its
//! certificate in the clear. That is enough to read it from devices whose
//! encryption is too old for a real connection.

const HANDSHAKE_RECORD: u8 = 22;
const CLIENT_HELLO: u8 = 1;
const CERTIFICATE: u8 = 11;
const TLS_1_0: [u8; 2] = [3, 1];
const TLS_1_2: [u8; 2] = [3, 3];

/// Everything old servers may insist on, best first: AES with ECDHE, DHE and
/// RSA key exchange, then 3DES and RC4. The last entry signals safe renegotiation.
const CIPHER_SUITES: &[u16] = &[
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009e, 0x009f, 0x0033, 0x0039,
    0x009c, 0x009d, 0x003c, 0x003d, 0x002f, 0x0035, 0xc012, 0x0016, 0x000a, 0x0005, 0x0004, 0x00ff,
];
/// X25519 and the NIST curves P-256, P-384 and P-521.
const GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019];
/// ECDSA and RSA with SHA-256, SHA-384, SHA-512 and SHA-1, and RSA-PSS.
const SIGNATURES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201,
];

/// The first message of a client that knows TLS 1.0 to 1.2.
pub fn client_hello(random: [u8; 32]) -> Vec<u8> {
    let extensions = [
        extension(10, &with_length(&bytes(GROUPS))),
        // Uncompressed curve points only.
        extension(11, &[1, 0]),
        extension(13, &with_length(&bytes(SIGNATURES))),
    ]
    .concat();
    let body = [
        &TLS_1_2[..],
        &random,
        // No session to resume.
        &[0],
        &with_length(&bytes(CIPHER_SUITES)),
        // No compression.
        &[1, 0],
        &with_length(&extensions),
    ]
    .concat();
    let message = [&[CLIENT_HELLO, 0][..], &with_length(&body)].concat();
    [&[HANDSHAKE_RECORD][..], &TLS_1_0, &with_length(&message)].concat()
}

/// The server's own certificate in what it has sent so far, in DER.
pub fn certificate(received: &[u8]) -> Option<Vec<u8>> {
    let handshake = handshake_bytes(received);
    let mut rest = &handshake[..];
    loop {
        let (&kind, after) = rest.split_first()?;
        let (message, next) = split_length(after)?;
        if kind == CERTIFICATE {
            let (chain, _) = split_length(message)?;
            return split_length(chain).map(|(first, _)| first.to_vec());
        }
        rest = next;
    }
}

/// The contents of the handshake records, which can split messages anywhere.
fn handshake_bytes(mut records: &[u8]) -> Vec<u8> {
    let mut handshake = Vec::new();
    while let [HANDSHAKE_RECORD, _, _, high, low, rest @ ..] = records {
        let length = u16::from_be_bytes([*high, *low]).into();
        let Some((content, next)) = rest.split_at_checked(length) else {
            break;
        };
        handshake.extend_from_slice(content);
        records = next;
    }
    handshake
}

/// Splits off what a three byte length in front says.
fn split_length(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let [a, b, c, rest @ ..] = data else {
        return None;
    };
    rest.split_at_checked(u32::from_be_bytes([0, *a, *b, *c]) as usize)
}

fn extension(kind: u16, content: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &with_length(content)].concat()
}

/// `content` behind its length in two bytes.
fn with_length(content: &[u8]) -> Vec<u8> {
    [&(content.len() as u16).to_be_bytes()[..], content].concat()
}

fn bytes(numbers: &[u16]) -> Vec<u8> {
    numbers.iter().flat_map(|n| n.to_be_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(content: &[u8]) -> Vec<u8> {
        [&[HANDSHAKE_RECORD, 3, 3][..], &with_length(content)].concat()
    }

    #[test]
    fn finds_the_certificate_across_records() {
        let hello = [2, 0, 0, 2, 9, 9];
        let certificate_message = [CERTIFICATE, 0, 0, 9, 0, 0, 6, 0, 0, 3, 7, 8, 9];
        let handshake = [&hello[..], &certificate_message].concat();
        let (start, end) = handshake.split_at(11);
        let received = [record(start), record(end)].concat();
        assert_eq!(certificate(&received), Some(vec![7, 8, 9]));
        assert_eq!(certificate(&received[..received.len() - 1]), None);
        assert_eq!(certificate(&[21, 3, 3, 0, 2, 2, 40]), None);
    }

    #[test]
    fn states_its_lengths() {
        let hello = client_hello([7; 32]);
        assert_eq!(hello[..3], [22, 3, 1]);
        assert_eq!(
            usize::from(u16::from_be_bytes([hello[3], hello[4]])),
            hello.len() - 5
        );
        assert_eq!(split_length(&hello[6..]).unwrap().1, b"");
    }
}
