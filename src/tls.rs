use native_tls::{Identity, TlsAcceptor, TlsConnector};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, PKCS_RSA_SHA256, RsaKeySize,
};

pub(crate) struct LocalTlsIdentity {
    pub(crate) fingerprint: String,
    pub(crate) connector: TlsConnector,
    pub(crate) acceptor: TlsAcceptor,
}

impl LocalTlsIdentity {
    pub(crate) fn new() -> Result<Self, String> {
        // macOS Security.framework cannot import rcgen's default EC key via native-tls.
        let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048)
            .map_err(|error| error.to_string())?;
        let mut params = CertificateParams::default();
        let mut distinguished_name = DistinguishedName::new();
        distinguished_name.push(DnType::CommonName, "LocalSend User");
        params.distinguished_name = distinguished_name;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let certificate = params
            .self_signed(&key)
            .map_err(|error| error.to_string())?;
        let digest = ring::digest::digest(&ring::digest::SHA256, certificate.der().as_ref());
        let fingerprint = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let identity =
            Identity::from_pkcs8(certificate.pem().as_bytes(), key.serialize_pem().as_bytes())
                .map_err(|error| format!("cannot load TLS identity: {error}"))?;
        let acceptor = TlsAcceptor::new(identity.clone())
            .map_err(|error| format!("cannot initialize TLS server: {error}"))?;
        let mut connector = TlsConnector::builder();
        connector
            .identity(identity)
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true);
        let connector = connector
            .build()
            .map_err(|error| format!("cannot initialize TLS: {error}"))?;

        Ok(Self {
            fingerprint,
            connector,
            acceptor,
        })
    }
}
