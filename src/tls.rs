//! TLS for the client listener: rustls with the aws-lc-rs provider, TLS 1.3 only.
//!
//! Key exchange:
//! - By default the server accepts aws-lc-rs's default groups: X25519MLKEM768 (hybrid
//!   post-quantum), SECP384R1, X25519 and SECP256R1. Which one a connection gets is decided
//!   by rustls's server ranking, not by the order of that list: post-quantum groups first,
//!   then P-384, then X25519 and P-256; ties go by the client's order. So a client that
//!   supports X25519MLKEM768 always gets it, and a classical client gets P-384 if it lists
//!   it. Either may take a HelloRetryRequest if the client's key share was for another
//!   group. OpenSSL 3.0 (redis:7) sends only an X25519 share, so it retries for P-384.
//! - With `require_post_quantum`, X25519MLKEM768 is the only group, so a client that can't
//!   use it fails the handshake. A client that supports it but sent a classical key share
//!   first is asked for the right one (a TLS 1.3 HelloRetryRequest).
//!
//! TLS 1.3 only: the ML-KEM groups exist only in TLS 1.3, and every client we target
//! (OpenSSL 1.1.1 or later, rustls) speaks it.
//!
//! `gen-cert` makes a self-signed certificate for development. Its private key is written
//! unencrypted; protect the file like `keys/master.key`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{CommonState, NamedGroup, ServerConfig, version};
use zeroize::Zeroizing;

/// File names `gen-cert` writes in its output directory.
pub const DEV_CERT_FILE: &str = "tls-cert.pem";
pub const DEV_KEY_FILE: &str = "tls-key.pem";

/// Names the development certificate is valid for. `host.docker.internal` is how
/// redis-cli running in Docker reaches the proxy on the host.
pub const DEV_CERT_HOSTS: [&str; 4] = ["localhost", "127.0.0.1", "::1", "host.docker.internal"];

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("cannot write {path}: {source}")]
    Write {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("{0} already exists; refusing to overwrite it")]
    Exists(PathBuf),

    #[error("invalid certificate PEM: {0}")]
    Certificate(String),

    #[error("the certificate file contains no certificate")]
    NoCertificate,

    #[error("invalid private key PEM: {0}")]
    Key(String),

    #[error("TLS configuration rejected: {0}")]
    Config(#[from] rustls::Error),

    #[error("cannot generate a certificate: {0}")]
    Generate(#[from] rcgen::Error),
}

/// The crypto provider: aws-lc-rs's defaults (X25519MLKEM768 and classical groups), or
/// only X25519MLKEM768 when post-quantum key exchange is required.
pub fn provider(require_post_quantum: bool) -> CryptoProvider {
    let default = aws_lc_rs::default_provider();
    if require_post_quantum {
        CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
            ..default
        }
    } else {
        default
    }
}

/// A server config from PEM text: the certificate chain (leaf first) and its private key.
pub fn server_config(
    cert_pem: &[u8],
    key_pem: &[u8],
    require_post_quantum: bool,
) -> Result<ServerConfig, TlsError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError::Certificate(e.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::NoCertificate);
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| TlsError::Key(e.to_string()))?;
    let config = ServerConfig::builder_with_provider(Arc::new(provider(require_post_quantum)))
        .with_protocol_versions(&[&version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(config)
}

/// The key exchange group a finished handshake agreed on, e.g. `X25519MLKEM768`.
pub fn negotiated_group(conn: &CommonState) -> Option<NamedGroup> {
    conn.negotiated_key_exchange_group().map(|g| g.name())
}

/// Read the certificate and key files and build the server config.
pub fn load_server_config(
    cert_file: &Path,
    key_file: &Path,
    require_post_quantum: bool,
) -> Result<ServerConfig, TlsError> {
    let read = |path: &Path| {
        fs::read(path).map_err(|source| TlsError::Read {
            path: path.to_path_buf(),
            source,
        })
    };
    let cert_pem = read(cert_file)?;
    let key_pem = Zeroizing::new(read(key_file)?);
    server_config(&cert_pem, &key_pem, require_post_quantum)
}

/// A self-signed certificate for `hosts` (DNS names or IP addresses), with an ECDSA P-256
/// key. Returns the certificate PEM and the private key PEM.
///
/// P-256 rather than rcgen's default P-384: it's the usual choice for TLS certificates,
/// and its signatures are several times cheaper to make and check, which shows up
/// directly in handshake time (see `bench/results/phase4-tls.md`).
pub fn self_signed(hosts: &[&str]) -> Result<(String, Zeroizing<String>), TlsError> {
    let names: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = rcgen::CertificateParams::new(names)?.self_signed(&key)?;
    Ok((cert.pem(), Zeroizing::new(key.serialize_pem())))
}

/// Paths of the files `write_dev_cert` created.
#[derive(Debug)]
pub struct DevCert {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
}

/// Create a self-signed development certificate and key in `dir`. Refuses to overwrite
/// either file; if writing fails half way, nothing is left behind.
pub fn write_dev_cert(dir: &Path) -> Result<DevCert, TlsError> {
    let cert_file = dir.join(DEV_CERT_FILE);
    let key_file = dir.join(DEV_KEY_FILE);
    for path in [&cert_file, &key_file] {
        if path.exists() {
            return Err(TlsError::Exists(path.clone()));
        }
    }
    let (cert_pem, key_pem) = self_signed(&DEV_CERT_HOSTS)?;
    fs::create_dir_all(dir).map_err(|source| TlsError::Write {
        path: dir.to_path_buf(),
        source,
    })?;
    write_new(&cert_file, cert_pem.as_bytes())?;
    if let Err(e) = write_new(&key_file, key_pem.as_bytes()) {
        let _ = fs::remove_file(&cert_file);
        return Err(e);
    }
    Ok(DevCert {
        cert_file,
        key_file,
    })
}

/// Write `bytes` to a file that must not exist yet (`create_new`, so there's no window
/// between checking and creating). A partly written file is removed.
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), TlsError> {
    let write_error = |source| TlsError::Write {
        path: path.to_path_buf(),
        source,
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => TlsError::Exists(path.to_path_buf()),
            _ => write_error(e),
        })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(write_error(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    fn dev_pems() -> (String, Zeroizing<String>) {
        self_signed(&["localhost", "127.0.0.1"]).unwrap()
    }

    #[test]
    fn a_self_signed_certificate_loads_in_both_modes() {
        let (cert, key) = dev_pems();
        for require in [false, true] {
            server_config(cert.as_bytes(), key.as_bytes(), require).unwrap();
        }
    }

    #[test]
    fn the_development_key_is_ecdsa_p256() {
        let (_, key) = dev_pems();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let signing = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(key)
            .unwrap();
        let p256 = rustls::SignatureScheme::ECDSA_NISTP256_SHA256;
        assert!(signing.choose_scheme(&[p256]).is_some());
    }

    #[test]
    fn default_groups_prefer_x25519mlkem768() {
        let names: Vec<NamedGroup> = provider(false).kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names[0], NamedGroup::X25519MLKEM768);
        assert!(names.contains(&NamedGroup::X25519), "classical fallback");
    }

    #[test]
    fn requiring_post_quantum_leaves_only_x25519mlkem768() {
        let names: Vec<NamedGroup> = provider(true).kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names, [NamedGroup::X25519MLKEM768]);
    }

    #[test]
    fn a_pem_without_a_certificate_is_rejected() {
        let (_, key) = dev_pems();
        // The key file holds no CERTIFICATE block.
        let err = server_config(key.as_bytes(), key.as_bytes(), false).unwrap_err();
        assert!(matches!(err, TlsError::NoCertificate), "{err}");
    }

    #[test]
    fn a_garbage_key_is_rejected() {
        let (cert, _) = dev_pems();
        let err = server_config(cert.as_bytes(), b"not a key", false).unwrap_err();
        assert!(matches!(err, TlsError::Key(_)), "{err}");
    }

    #[test]
    fn a_key_that_does_not_match_the_certificate_is_rejected() {
        let (cert, _) = dev_pems();
        let (_, other_key) = dev_pems();
        let err = server_config(cert.as_bytes(), other_key.as_bytes(), false).unwrap_err();
        assert!(matches!(err, TlsError::Config(_)), "{err}");
    }

    #[test]
    fn a_missing_file_names_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope.pem");
        let err = load_server_config(&missing, &missing, false).unwrap_err();
        assert!(err.to_string().contains("nope.pem"), "{err}");
    }

    #[test]
    fn dev_cert_files_load_and_are_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("keys");
        let written = write_dev_cert(&out).unwrap();
        load_server_config(&written.cert_file, &written.key_file, true).unwrap();

        let before = fs::read(&written.key_file).unwrap();
        let err = write_dev_cert(&out).unwrap_err();
        assert!(matches!(err, TlsError::Exists(_)), "{err}");
        assert_eq!(
            fs::read(&written.key_file).unwrap(),
            before,
            "key unchanged"
        );
    }

    #[test]
    fn dev_cert_refuses_if_only_the_key_exists() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(DEV_KEY_FILE), b"existing").unwrap();
        let err = write_dev_cert(dir.path()).unwrap_err();
        assert!(matches!(err, TlsError::Exists(_)), "{err}");
        assert!(
            !dir.path().join(DEV_CERT_FILE).exists(),
            "no cert left behind"
        );
    }
}
