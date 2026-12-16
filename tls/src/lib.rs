// Copyright (c) 2026 MASSA LABS <info@massa.net>

//! The rustls crypto provider of TLS servers and clients: aws-lc-rs, with the hybrid
//! X25519 + ML-KEM-768 key exchange first.
//!
//! With it, a session recorded today cannot be decrypted later with a quantum computer. Both
//! ends must support the hybrid group; with a peer that does not, the classical groups apply.
//! Certificates are not concerned: they stay classical, and forging one needs a quantum computer
//! at the time of the connection.

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;

/// aws-lc-rs with X25519MLKEM768 first, then the classical groups.
///
/// The order is the one a client offers. A rustls server follows the order of its client instead:
/// it takes the hybrid group from the clients that list it first (OpenSSL 3.5, recent browsers,
/// this provider), and X25519 from one that lists X25519 first, even with both key shares sent.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// Make [`provider`] the one of the process, for the TLS users that name none. reqwest is one:
/// without a process default it takes `ring`, which has no ML-KEM.
///
/// To call at the start of `main`: the first provider installed stays. Returns whether it is
/// this one.
pub fn install_default_provider() -> bool {
    provider().install_default().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{NamedGroup, ServerConfig, ServerConnection, Stream};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    /// One HTTPS answer from a server limited to `kx_groups`, and the group it negotiated.
    fn request(kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> NamedGroup {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let der = CertificateDer::from(cert.serialize_der().unwrap());
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(cert.serialize_private_key_der()));
        let server_provider = CryptoProvider {
            kx_groups,
            ..aws_lc_rs::default_provider()
        };
        let config = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der.clone()], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("https://localhost:{}/", address.port());
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().unwrap();
            let mut connection = ServerConnection::new(Arc::new(config)).unwrap();
            let mut tls = Stream::new(&mut connection, &mut tcp);
            let mut received = [0u8; 4096];
            let _ = tls.read(&mut received).unwrap();
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            tls.conn.send_close_notify();
            let _ = tls.flush();
            connection.negotiated_key_exchange_group().unwrap().name()
        });
        // A client that names no provider, with its certificate check on.
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .resolve("localhost", address)
            .add_root_certificate(reqwest::Certificate::from_der(&der).unwrap())
            .build()
            .unwrap();
        assert_eq!(client.get(&url).send().unwrap().text().unwrap(), "ok");
        server.join().unwrap()
    }

    #[test]
    fn reqwest_takes_the_hybrid_exchange_and_falls_back_to_x25519() {
        install_default_provider();
        assert_eq!(
            request(vec![kx_group::X25519MLKEM768]),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            request(vec![kx_group::X25519MLKEM768, kx_group::X25519]),
            NamedGroup::X25519MLKEM768
        );
        // A server without ML-KEM asks for another key share.
        assert_eq!(request(vec![kx_group::X25519]), NamedGroup::X25519);
    }
}
