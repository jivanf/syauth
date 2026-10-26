//! Local TLS identity generation, not enrollment or biometric authorization.
use rustls::pki_types::CertificateDer;
use zeroize::Zeroizing;

/// Fixed TLS service name, authenticated only against explicitly enrolled pins.
pub const SERVER_NAME: &str = "syauth-vault.invalid";

/// Generate a fresh transport identity; callers must authenticate its public pin.
pub fn generate() -> Result<(CertificateDer<'static>, Zeroizing<Vec<u8>>), rcgen::Error> {
    let key = Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?);
    let certificate = rcgen::CertificateParams::new(vec![SERVER_NAME.into()])?.self_signed(&*key)?;
    Ok((certificate.der().clone(), Zeroizing::new(key.serialize_der())))
}
