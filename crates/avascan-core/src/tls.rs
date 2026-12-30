//! TLS connections to devices, to read what they say about themselves. Most
//! sign their own certificates, so any certificate is taken: nothing secret
//! may be sent over these connections.

use crate::protocols::tls;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Longest a handshake may take, however slowly the device trickles bytes.
const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(4);
/// Most that is read to get to a certificate.
const MAX_HANDSHAKE: usize = 64 * 1024;

/// Our TLS runs on ring, whose build needs nothing but a C compiler on every
/// target; the replacement rustls suggests adds post-quantum key exchange only.
#[allow(deprecated)]
pub fn crypto_provider() -> CryptoProvider {
    ring::default_provider()
}

/// What came of a handshake. The certificate arrives before the end of it,
/// so there can be one without a connection.
#[derive(Default)]
pub struct Handshake {
    pub stream: Option<StreamOwned<ClientConnection, TcpStream>>,
    /// The device's own certificate, in DER.
    pub certificate: Option<Vec<u8>>,
}

/// Starts TLS on a connection to a device.
pub fn handshake(tcp: TcpStream) -> Handshake {
    let verifier = Arc::new(TakeAny {
        provider: crypto_provider(),
        certificate: OnceLock::new(),
    });
    let stream = connect(tcp, verifier.clone()).ok();
    Handshake {
        stream,
        certificate: verifier.certificate.get().cloned(),
    }
}

/// Reads the certificate, in DER, of a device whose encryption is too old for
/// [`handshake`], without completing the connection.
pub fn old_certificate(mut tcp: TcpStream) -> Option<Vec<u8>> {
    tcp.write_all(&tls::client_hello(rand::random())).ok()?;
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    let mut received = Vec::new();
    let mut chunk = [0; 2048];
    while received.len() < MAX_HANDSHAKE && Instant::now() < deadline {
        let len = tcp.read(&mut chunk).ok().filter(|len| *len > 0)?;
        received.extend_from_slice(&chunk[..len]);
        if let Some(certificate) = tls::certificate(&received) {
            return Some(certificate);
        }
    }
    None
}

fn connect(
    mut tcp: TcpStream,
    verifier: Arc<TakeAny>,
) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
    let config = ClientConfig::builder_with_provider(Arc::new(verifier.provider.clone()))
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let device = ServerName::from(tcp.peer_addr()?.ip());
    let mut tls = ClientConnection::new(Arc::new(config), device).map_err(io::Error::other)?;
    let deadline = Instant::now() + HANDSHAKE_DEADLINE;
    while tls.is_handshaking() {
        if Instant::now() > deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if tls.wants_write() {
            tls.write_tls(&mut tcp)?;
        } else if tls.read_tls(&mut tcp)? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        } else {
            tls.process_new_packets().map_err(io::Error::other)?;
        }
    }
    Ok(StreamOwned::new(tls, tcp))
}

/// Takes any certificate and keeps it.
#[derive(Debug)]
struct TakeAny {
    provider: CryptoProvider,
    certificate: OnceLock<Vec<u8>>,
}

impl ServerCertVerifier for TakeAny {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _device: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.certificate.get_or_init(|| certificate.to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _certificate: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
