//! What a TLS certificate says about the device that shows it.

use crate::names::{is_placeholder, without_legal_form};
use x509_cert::der::Decode;
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::Certificate;

/// Organisations that certificate tools fill in by themselves.
const DEFAULT_ORGANIZATIONS: &[&str] = &["Internet Widgits Pty Ltd", "Default Company Ltd"];

/// The name in a DER certificate, with the organisation if it names one:
/// `Super Micro Computer (IPMI)`. Makers often put the same certificate into
/// every unit, which the organisation makes plain.
pub fn device_name(der: &[u8]) -> Option<String> {
    let certificate = Certificate::from_der(der).ok()?;
    let certificate = certificate.tbs_certificate();
    let subject = certificate.subject();
    let common_name = subject.common_name().ok().flatten().map(String::from);
    let alternatives = certificate
        .get_extension::<SubjectAltName>()
        .ok()
        .flatten()
        .map(|(_, names)| names.0)
        .unwrap_or_default();
    let dns_names = alternatives.into_iter().filter_map(|name| match name {
        GeneralName::DnsName(name) => Some(name.to_string()),
        _ => None,
    });
    let name = common_name
        .into_iter()
        .chain(dns_names)
        .find(|name| !is_placeholder(name))?;
    let organization = subject.organization().ok().flatten().map(String::from);
    Some(
        match organization
            .filter(|o| !is_placeholder(o) && !DEFAULT_ORGANIZATIONS.contains(&o.as_str()))
        {
            Some(organization) => format!("{} ({name})", without_legal_form(&organization)),
            None => name,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{prelude::BASE64_STANDARD, Engine};

    /// O=Super Micro Computer, Inc., CN=IPMI
    const MAKERS: &str = "MIIBvjCCAWOgAwIBAgIUFa6SNkqDkDLDt2Gk8Yk6f86bXBQwCgYIKoZIzj0EAwIwNDEjMCEG\
         A1UECgwaU3VwZXIgTWljcm8gQ29tcHV0ZXIsIEluYy4xDTALBgNVBAMMBElQTUkwHhcNMjYx\
         MjMwMDAyMTE2WhcNMzYxMjI3MDAyMTE2WjA0MSMwIQYDVQQKDBpTdXBlciBNaWNybyBDb21w\
         dXRlciwgSW5jLjENMAsGA1UEAwwESVBNSTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGhZ\
         22l0gcv8llVPbKT/7uxvFLcT4hgKykpIMnsoP1LyaY9Tm7Udbc9xDk1tnNkKD5O1m65No5/N\
         YywSXAms4pajUzBRMB0GA1UdDgQWBBQdyQ+tZxkUhjk2B59E8Adh5gb6lzAfBgNVHSMEGDAW\
         gBQdyQ+tZxkUhjk2B59E8Adh5gb6lzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kA\
         MEYCIQDaPmqtAyuQZ8+16unCsbGQ6T4u6CJIZ8ZIvQNs2s1+lgIhAJiVn26E+Om8swdYQ2tK\
         8DEhCAo+1YwIv/SrxM1VmHpp";
    /// CN=192.168.0.1, with the alternative names 192.168.0.1 and stagebox.lan
    const OWN: &str = "MIIBoTCCAUagAwIBAgIUFQfkI1yNV2HuOIbq7ngXN64U7X0wCgYIKoZIzj0EAwIwFjEUMBIG\
         A1UEAwwLMTkyLjE2OC4wLjEwHhcNMjYxMjMwMDAyMTE2WhcNMzYxMjI3MDAyMTE2WjAWMRQw\
         EgYDVQQDDAsxOTIuMTY4LjAuMTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABBYLJCNC3oq3\
         I6reJCF/SoRvsImtbJtmi1AAtoPXJdHHABaPzD+84R3ePGWIWdhAPrcCHT/OIyqEBqX4o4MV\
         REKjcjBwMB0GA1UdDgQWBBQVPj92yHXEh+MemDHApPJKfJDUbDAfBgNVHSMEGDAWgBQVPj92\
         yHXEh+MemDHApPJKfJDUbDAPBgNVHRMBAf8EBTADAQH/MB0GA1UdEQQWMBSHBMCoAAGCDHN0\
         YWdlYm94LmxhbjAKBggqhkjOPQQDAgNJADBGAiEAlQgRegvbh7OanoAuvlPVYXDR0jWkiVSP\
         7dIVmAn48w4CIQCeSRKW8WzzSTFxlAyOOzx32PkwcC6PIsSIlz1sdAEnkw==";

    #[test]
    fn reads_the_name_and_organisation() {
        let name = |certificate| device_name(&BASE64_STANDARD.decode(certificate).unwrap());
        assert_eq!(name(MAKERS).as_deref(), Some("Super Micro Computer (IPMI)"));
        assert_eq!(name(OWN).as_deref(), Some("stagebox.lan"));
        assert_eq!(device_name(b"no certificate"), None);
    }
}
