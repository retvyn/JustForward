use std::io::Result;
use std::sync::Arc;
use std::fmt::{Debug, Display, Formatter};

use super::{IOStream, AsyncAccept, AsyncConnect};

pub use tokio_rustls;
pub use tokio_rustls::rustls;
use rustls::client::ClientConfig;
use rustls::server::ServerConfig;
use rustls::pki_types::ServerName;

use tokio_rustls::{TlsAcceptor, TlsConnector};
pub use tokio_rustls::client::TlsStream as TlsClientStream;
pub use tokio_rustls::server::TlsStream as TlsServerStream;

pub fn install_provider() {
    #[cfg(feature = "tls-ring")]
    {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    #[cfg(all(feature = "tls-awslc", not(feature = "tls-ring")))]
    {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

// ========== client ==========
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientConf {
    pub sni: String,
    pub alpn: Vec<Vec<u8>>,
    pub insecure: bool,
    pub early_data: bool,
    pub ktls: bool,
}

impl Display for TlsClientConf {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let mut alpn = [0u8; 64];
        let mut cursor = 1;
        alpn[0] = b'[';
        for (i, b) in self.alpn.iter().enumerate() {
            if cursor + b.len() + 3 >= alpn.len() {
                break;
            }
            alpn[cursor..cursor + b.len()].copy_from_slice(b);
            cursor += b.len();
            if i != self.alpn.len() - 1 {
                alpn[cursor..cursor + 2].copy_from_slice(b", ");
                cursor += 2;
            }
        }
        alpn[cursor] = b']';

        let alpn = std::str::from_utf8(&alpn[..cursor + 1]).unwrap_or("[]");

        write!(
            f,
            "sni: {}, alpn: {}, insecure: {}, early_data: {}, ktls: {}",
            self.sni, alpn, self.insecure, self.early_data, self.ktls
        )
    }
}

#[derive(Clone)]
pub struct TlsConnect<T> {
    conn: T,
    sni: ServerName<'static>,
    cc: TlsConnector,
    ktls: bool,
}

impl<T> Display for TlsConnect<T>
where
    T: Display,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { write!(f, "[tls]{}", self.conn) }
}

impl<T> Debug for TlsConnect<T>
where
    T: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsConnect")
            .field("conn", &self.conn)
            .field("sni", &self.sni)
            .field("ktls", &self.ktls)
            .finish()
    }
}

impl<T> TlsConnect<T> {
    pub fn new(conn: T, conf: TlsClientConf) -> Self {
        let TlsClientConf {
            sni,
            alpn,
            insecure,
            early_data,
            ktls,
        } = conf;
        let sni = ServerName::try_from(sni).expect("invalid DNS name");

        let mut conf = if !insecure {
            ClientConfig::builder()
                .with_root_certificates(utils::firefox_roots())
                .with_no_client_auth()
        } else {
            ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(utils::SkipVerify {}))
                .with_no_client_auth()
        };

        conf.enable_early_data = early_data;
        conf.enable_secret_extraction = ktls && !early_data;
        conf.alpn_protocols = alpn;

        Self {
            conn,
            sni,
            cc: Arc::new(conf).into(),
            ktls: ktls && !early_data,
        }
    }

    // use shared roots (fallible, never panics on invalid SNI)
    pub fn try_new_shared(conn: T, conf: TlsClientConf) -> std::result::Result<Self, String> {
        let TlsClientConf {
            sni,
            alpn,
            insecure,
            early_data,
            ktls,
        } = conf;

        let sni = ServerName::try_from(sni)
            .map_err(|e| format!("invalid TLS client SNI / DNS name: {}", e))?;

        let verifier = utils::try_new_verifier(insecure)?;
        let mut conf = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();

        conf.enable_early_data = early_data;
        conf.enable_secret_extraction = ktls && !early_data;
        conf.alpn_protocols = alpn;

        Ok(Self {
            conn,
            sni,
            cc: Arc::new(conf).into(),
            ktls: ktls && !early_data,
        })
    }

    // use shared roots
    pub fn new_shared(conn: T, conf: TlsClientConf) -> Self {
        Self::try_new_shared(conn, conf).unwrap_or_else(|e| panic!("{e}"))
    }

    #[inline]
    pub fn connector(&self) -> &TlsConnector {
        &self.cc
    }

    #[inline]
    pub fn sni(&self) -> &ServerName<'static> {
        &self.sni
    }

    #[inline]
    pub fn ktls_enabled(&self) -> bool {
        self.ktls
    }
}

impl<S, T> AsyncConnect<S> for TlsConnect<T>
where
    S: IOStream,
    T: AsyncConnect<S>,
{
    type Stream = TlsClientStream<T::Stream>;

    async fn connect(&self, stream: S, buf: &mut [u8]) -> Result<Self::Stream> {
        let sni = self.sni.clone();
        let stream = self.conn.connect(stream, buf).await?;
        self.cc.connect(sni, stream).await
    }
}

// ========== server ==========
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsServerConf {
    pub crt: String,
    pub key: String,
    pub ocsp: String,
    pub server_name: String,
    pub ktls: bool,
}

impl Display for TlsServerConf {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cert: {}, key: {}, ocsp: {}, server_name: {}, ktls: {}",
            self.crt, self.key, self.ocsp, self.server_name, self.ktls
        )
    }
}

#[derive(Clone)]
pub struct TlsAccept<T> {
    lis: T,
    ac: TlsAcceptor,
    ktls: bool,
    cert_generation: u64,
}

impl<T> Display for TlsAccept<T>
where
    T: Display,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result { write!(f, "[tls]{}", self.lis) }
}

impl<T> Debug for TlsAccept<T>
where
    T: Debug,
{
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsAccept")
            .field("lis", &self.lis)
            .field("ktls", &self.ktls)
            .finish()
    }
}

impl<T> TlsAccept<T> {
    pub fn new(lis: T, conf: TlsServerConf) -> Self {
        let TlsServerConf {
            crt,
            key,
            ocsp,
            server_name,
            ktls,
        } = conf;

        let (cert, key) = if !crt.is_empty() && !key.is_empty() {
            (
                utils::read_certificates(&crt).expect("failed to read certificate"),
                utils::read_private_key(&key).expect("failed to read private key"),
            )
        } else if !server_name.is_empty() {
            utils::generate_self_signed(&server_name)
        } else {
            panic!("no certificate or private key supplied")
        };

        let ocsp = if !ocsp.is_empty() {
            utils::read_ocsp(&ocsp).expect("failed to read ocsp")
        } else {
            Vec::new()
        };

        let mut conf = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert_with_ocsp(cert, key, ocsp)
            .expect("bad certificate or key");
        conf.enable_secret_extraction = ktls;

        Self {
            lis,
            ac: Arc::new(conf).into(),
            ktls,
            cert_generation: utils::next_cert_generation(),
        }
    }

    // use shared cert, key (fallible, performs file I/O outside global cache locks)
    pub fn try_new_shared(lis: T, conf: TlsServerConf) -> std::result::Result<Self, String> {
        let TlsServerConf {
            crt,
            key,
            ocsp,
            server_name,
            ktls,
        } = conf;

        let cert_resolver = if !crt.is_empty() && !key.is_empty() {
            utils::try_new_crt_key_resolver(crt, key, ocsp)?
        } else if !server_name.is_empty() {
            utils::try_new_self_signed_resolver(server_name)?
        } else {
            return Err("no certificate/private key or server_name supplied".to_string());
        };
        let cert_generation = cert_resolver.generation();

        let mut conf = ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(cert_resolver);
        conf.enable_secret_extraction = ktls;

        Ok(Self {
            lis,
            ac: Arc::new(conf).into(),
            ktls,
            cert_generation,
        })
    }

    // use shared cert, key
    pub fn new_shared(lis: T, conf: TlsServerConf) -> Self {
        Self::try_new_shared(lis, conf).unwrap_or_else(|e| panic!("{e}"))
    }

    #[inline]
    pub fn acceptor(&self) -> &TlsAcceptor {
        &self.ac
    }

    #[inline]
    pub fn ktls_enabled(&self) -> bool {
        self.ktls
    }

    #[inline]
    pub fn cert_generation(&self) -> u64 {
        self.cert_generation
    }
}

impl<S, T> AsyncAccept<S> for TlsAccept<T>
where
    S: IOStream,
    T: AsyncAccept<S>,
{
    type Stream = TlsServerStream<T::Stream>;

    async fn accept(&self, stream: S, buf: &mut [u8]) -> Result<Self::Stream> {
        let stream = self.lis.accept(stream, buf).await?;
        self.ac.accept(stream).await
    }
}

#[allow(unused)]
mod utils {
    pub use client::*;
    pub use server::*;

    mod client {
        use std::sync::Arc;
        use lazy_static::lazy_static;

        use tokio_rustls::rustls::{self, pki_types};
        use pki_types::{CertificateDer, ServerName};
        use rustls::{RootCertStore, DigitallySignedStruct, SignatureScheme};
        use rustls::client::WebPkiServerVerifier;
        use rustls::client::danger::{ServerCertVerified, ServerCertVerifier, HandshakeSignatureValid};

        pub fn firefox_roots() -> RootCertStore {
            use webpki_roots::TLS_SERVER_ROOTS;
            RootCertStore {
                roots: Vec::from(TLS_SERVER_ROOTS),
            }
        }

        #[derive(Debug)]
        pub struct SkipVerify {}
        impl ServerCertVerifier for SkipVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &CertificateDer<'_>,
                _intermediates: &[CertificateDer<'_>],
                _server_name: &ServerName,
                _ocsp_response: &[u8],
                _now: pki_types::UnixTime,
            ) -> Result<ServerCertVerified, rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }

            fn verify_tls12_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn verify_tls13_signature(
                &self,
                _message: &[u8],
                _cert: &CertificateDer<'_>,
                _dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, rustls::Error> {
                Ok(HandshakeSignatureValid::assertion())
            }

            fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
                vec![
                    SignatureScheme::RSA_PKCS1_SHA1,
                    SignatureScheme::ECDSA_SHA1_Legacy,
                    SignatureScheme::RSA_PKCS1_SHA256,
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::RSA_PKCS1_SHA384,
                    SignatureScheme::ECDSA_NISTP384_SHA384,
                    SignatureScheme::RSA_PKCS1_SHA512,
                    SignatureScheme::ECDSA_NISTP521_SHA512,
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                    SignatureScheme::RSA_PSS_SHA512,
                    SignatureScheme::ED25519,
                    SignatureScheme::ED448,
                ]
            }
        }

        fn new_insecure_verifier() -> Arc<SkipVerify> {
            lazy_static! {
                static ref ARC: Arc<SkipVerify> = Arc::new(SkipVerify {});
            }
            ARC.clone()
        }

        fn try_new_firefox_verifier() -> Result<Arc<WebPkiServerVerifier>, String> {
            use std::sync::OnceLock;
            static CELL: OnceLock<Arc<WebPkiServerVerifier>> = OnceLock::new();
            if let Some(v) = CELL.get() {
                return Ok(v.clone());
            }
            let built = WebPkiServerVerifier::builder(Arc::new(firefox_roots()))
                .build()
                .map_err(|e| format!("failed to build WebPkiServerVerifier: {}", e))?;
            Ok(CELL.get_or_init(|| built).clone())
        }

        pub fn try_new_verifier(insecure: bool) -> Result<Arc<dyn ServerCertVerifier>, String> {
            if insecure {
                Ok(new_insecure_verifier())
            } else {
                Ok(try_new_firefox_verifier()?)
            }
        }

        pub fn new_verifier(insecure: bool) -> Arc<dyn ServerCertVerifier> {
            try_new_verifier(insecure).unwrap_or_else(|e| panic!("{e}"))
        }
    }

    mod server {
        use std::io::{BufReader, Cursor, Read, Result};
        use std::fs::{self, File};
        use std::sync::{Arc, Mutex};
        use std::sync::atomic::{AtomicU64, Ordering};

        use tokio_rustls::rustls::{self, pki_types};
        use pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer as Der};
        use rustls::sign;
        use rustls::server::ResolvesServerCert;
        use rustls::server::ClientHello;

        use rustls_pemfile::Item;

        use lazy_static::lazy_static;

        static CERT_GENERATION: AtomicU64 = AtomicU64::new(1);

        pub fn next_cert_generation() -> u64 {
            CERT_GENERATION.fetch_add(1, Ordering::Relaxed)
        }

        fn parse_certificates_bytes(bytes: &[u8]) -> Vec<CertificateDer<'static>> {
            let mut cursor = Cursor::new(bytes);
            let mut certs = Vec::new();
            while let Ok(Some(item)) = rustls_pemfile::read_one(&mut cursor) {
                if let Item::X509Certificate(cert) = item {
                    certs.push(cert);
                }
            }
            if certs.is_empty() && !bytes.is_empty() {
                certs = vec![CertificateDer::from(bytes.to_vec())];
            }
            certs
        }

        fn parse_private_key_bytes(bytes: &[u8]) -> std::result::Result<PrivateKeyDer<'static>, String> {
            let mut cursor = Cursor::new(bytes);
            let mut priv_key = None;
            while let Ok(Some(item)) = rustls_pemfile::read_one(&mut cursor) {
                priv_key = Some(match item {
                    Item::Pkcs1Key(k) => k.into(),
                    Item::Pkcs8Key(k) => k.into(),
                    Item::Sec1Key(k) => k.into(),
                    _ => continue,
                });
                break;
            }
            if let Some(k) = priv_key {
                Ok(k)
            } else if !bytes.is_empty() {
                Ok(Der::from(bytes.to_vec()).into())
            } else {
                Err("private key file is empty".to_string())
            }
        }

        pub fn read_certificates(path: &str) -> Result<Vec<CertificateDer<'static>>> {
            let mut file = BufReader::new(File::open(path)?);
            let mut certs = Vec::new();

            // pem
            while let Ok(Some(item)) = rustls_pemfile::read_one(&mut file) {
                if let Item::X509Certificate(cert) = item {
                    certs.push(cert);
                }
            }

            // der
            if certs.is_empty() {
                certs = vec![CertificateDer::from(fs::read(path)?)];
            }

            Ok(certs)
        }

        pub fn read_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
            let mut file = BufReader::new(File::open(path)?);
            let mut priv_key = None;

            // pem
            while let Ok(Some(item)) = rustls_pemfile::read_one(&mut file) {
                priv_key = Some(match item {
                    Item::Pkcs1Key(k) => k.into(),
                    Item::Pkcs8Key(k) => k.into(),
                    Item::Sec1Key(k) => k.into(),
                    _ => continue,
                });
                break;
            }

            // der
            priv_key.map_or_else(|| fs::read(path).map(|x| Der::from(x).into()), Ok)
        }

        pub fn read_ocsp(path: &str) -> Result<Vec<u8>> { fs::read(path) }

        pub fn try_generate_self_signed(
            server_name: &str,
        ) -> std::result::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
            use rcgen::{CertifiedKey, generate_simple_self_signed as make};

            let CertifiedKey {
                cert,
                signing_key: key,
            } = make(vec![server_name.to_string()]).map_err(|e| {
                format!(
                    "failed to generate self-signed certificate for {}: {}",
                    server_name, e
                )
            })?;

            let key = Der::from(key.serialize_der()).into();
            let cert = cert.der().to_owned();

            Ok((vec![cert], key))
        }

        pub fn generate_self_signed(
            server_name: &str,
        ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
            try_generate_self_signed(server_name).unwrap_or_else(|e| panic!("{e}"))
        }

        #[derive(Debug)]
        pub struct AlwaysResolvesChain {
            certified: Arc<sign::CertifiedKey>,
            generation: u64,
        }

        impl AlwaysResolvesChain {
            pub fn generation(&self) -> u64 {
                self.generation
            }
        }

        impl ResolvesServerCert for AlwaysResolvesChain {
            fn resolve(&self, _: ClientHello) -> Option<Arc<sign::CertifiedKey>> {
                Some(Arc::clone(&self.certified))
            }
        }

        pub fn try_new_resolver(
            cert: Vec<CertificateDer<'static>>,
            priv_key: &PrivateKeyDer,
            ocsp: Option<Vec<u8>>,
        ) -> std::result::Result<Arc<AlwaysResolvesChain>, String> {
            #[cfg(feature = "tls-ring")]
            use rustls::crypto::ring as crypto;
            #[cfg(all(feature = "tls-awslc", not(feature = "tls-ring")))]
            use rustls::crypto::aws_lc_rs as crypto;

            if cert.is_empty() {
                return Err("certificate chain is empty".to_string());
            }

            let key = crypto::sign::any_supported_type(priv_key)
                .map_err(|e| format!("invalid TLS private key: {}", e))?;
            let certified = sign::CertifiedKey { cert, key, ocsp };
            certified
                .end_entity_cert()
                .map_err(|e| format!("invalid TLS end-entity certificate: {}", e))?;
            certified
                .keys_match()
                .map_err(|e| format!("TLS certificate and private key do not match: {}", e))?;
            Ok(Arc::new(AlwaysResolvesChain {
                certified: Arc::new(certified),
                generation: next_cert_generation(),
            }))
        }

        pub fn new_resolver(
            cert: Vec<CertificateDer<'static>>,
            priv_key: &PrivateKeyDer,
            ocsp: Option<Vec<u8>>,
        ) -> Arc<AlwaysResolvesChain> {
            try_new_resolver(cert, priv_key, ocsp).unwrap_or_else(|e| panic!("{e}"))
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct FileFingerprint {
            mtime: Option<std::time::SystemTime>,
            len: u64,
            #[cfg(unix)]
            dev: u64,
            #[cfg(unix)]
            ino: u64,
        }

        fn fingerprint_from_metadata(meta: &fs::Metadata) -> FileFingerprint {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                FileFingerprint {
                    mtime: meta.modified().ok(),
                    len: meta.len(),
                    dev: meta.dev(),
                    ino: meta.ino(),
                }
            }
            #[cfg(not(unix))]
            {
                FileFingerprint {
                    mtime: meta.modified().ok(),
                    len: meta.len(),
                }
            }
        }

        fn file_fingerprint(path: &str) -> std::result::Result<FileFingerprint, String> {
            let meta = fs::metadata(path).map_err(|e| format!("failed to stat {}: {}", path, e))?;
            Ok(fingerprint_from_metadata(&meta))
        }

        const MAX_TLS_FILE_BYTES: usize = 1024 * 1024;
        const MAX_SELF_SIGNED_CACHE: usize = 256;

        fn read_file_with_fingerprint(path: &str) -> std::result::Result<(Vec<u8>, FileFingerprint), String> {
            let file = File::open(path).map_err(|e| format!("failed to open {}: {}", path, e))?;
            let meta_before = file
                .metadata()
                .map_err(|e| format!("failed to stat {}: {}", path, e))?;
            if meta_before.len() > MAX_TLS_FILE_BYTES as u64 {
                return Err(format!(
                    "TLS file {} exceeds {} byte limit",
                    path, MAX_TLS_FILE_BYTES
                ));
            }
            let fp_before = fingerprint_from_metadata(&meta_before);
            let mut bytes = Vec::with_capacity((meta_before.len() as usize).min(MAX_TLS_FILE_BYTES));
            let mut limited = file.take((MAX_TLS_FILE_BYTES as u64) + 1);
            limited
                .read_to_end(&mut bytes)
                .map_err(|e| format!("failed to read {}: {}", path, e))?;
            if bytes.len() > MAX_TLS_FILE_BYTES {
                return Err(format!(
                    "TLS file {} exceeds {} byte limit",
                    path, MAX_TLS_FILE_BYTES
                ));
            }
            let file = limited.into_inner();
            let meta_after = file
                .metadata()
                .map_err(|e| format!("failed to stat {}: {}", path, e))?;
            let fp_after = fingerprint_from_metadata(&meta_after);
            if fp_before != fp_after {
                return Err(format!("TLS file {} changed while reading", path));
            }
            Ok((bytes, fp_after))
        }

        #[derive(Debug, Clone, PartialEq, Eq)]
        struct CrtKeyCacheKey {
            crt: String,
            key: String,
            ocsp: String,
            crt_fp: FileFingerprint,
            key_fp: FileFingerprint,
            ocsp_fp: Option<FileFingerprint>,
        }

        pub fn try_new_self_signed_resolver(
            server_name: String,
        ) -> std::result::Result<Arc<AlwaysResolvesChain>, String> {
            type Store = Mutex<Vec<(String, Arc<AlwaysResolvesChain>)>>;
            lazy_static! {
                static ref STORE: Store = { Mutex::new(Vec::new()) };
            }

            {
                let store = STORE.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(x) = store.iter().find(|(x, _)| *x == server_name) {
                    return Ok(x.1.clone());
                }
            }

            // Generate certificate & signing key outside the global cache lock.
            let (cert, key) = try_generate_self_signed(&server_name)?;
            let resolver = try_new_resolver(cert, &key, None)?;

            let mut store = STORE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(x) = store.iter().find(|(x, _)| *x == server_name) {
                return Ok(x.1.clone());
            }
            if store.len() >= MAX_SELF_SIGNED_CACHE {
                store.remove(0);
            }
            store.push((server_name, resolver.clone()));
            store.shrink_to_fit();

            Ok(resolver)
        }

        pub fn new_self_signed_resolver(server_name: String) -> Arc<AlwaysResolvesChain> {
            try_new_self_signed_resolver(server_name).unwrap_or_else(|e| panic!("{e}"))
        }

        pub fn try_new_crt_key_resolver(
            crt: String,
            key: String,
            ocsp: String,
        ) -> std::result::Result<Arc<AlwaysResolvesChain>, String> {
            type Store = Mutex<Vec<(CrtKeyCacheKey, Arc<AlwaysResolvesChain>)>>;
            lazy_static! {
                static ref STORE: Store = { Mutex::new(Vec::new()) };
            }

            // Fast-path cache lookup using current path fingerprints outside the lock.
            let probe_key = CrtKeyCacheKey {
                crt: crt.clone(),
                key: key.clone(),
                ocsp: ocsp.clone(),
                crt_fp: file_fingerprint(&crt)?,
                key_fp: file_fingerprint(&key)?,
                ocsp_fp: if !ocsp.is_empty() {
                    Some(file_fingerprint(&ocsp)?)
                } else {
                    None
                },
            };

            {
                let store = STORE.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(x) = store.iter().find(|(k, _)| *k == probe_key) {
                    return Ok(x.1.clone());
                }
            }

            // Read & stat via open File handles outside the global lock (no stat-then-open TOCTOU).
            let (crt_bytes, crt_fp) = read_file_with_fingerprint(&crt)?;
            let (key_bytes, key_fp) = read_file_with_fingerprint(&key)?;
            let (ocsp_bytes, ocsp_fp) = if !ocsp.is_empty() {
                let (b, fp) = read_file_with_fingerprint(&ocsp)?;
                (Some(b), Some(fp))
            } else {
                (None, None)
            };

            let cert = parse_certificates_bytes(&crt_bytes);
            let priv_key = parse_private_key_bytes(&key_bytes)?;
            let resolver = try_new_resolver(cert, &priv_key, ocsp_bytes)?;

            let actual_key = CrtKeyCacheKey {
                crt: crt.clone(),
                key: key.clone(),
                ocsp: ocsp.clone(),
                crt_fp,
                key_fp,
                ocsp_fp,
            };

            let mut store = STORE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(x) = store.iter().find(|(k, _)| *k == actual_key) {
                return Ok(x.1.clone());
            }
            // Evict any superseded entry for the same (crt, key, ocsp) paths on renewal.
            store.retain(|(k, _)| !(k.crt == actual_key.crt && k.key == actual_key.key && k.ocsp == actual_key.ocsp));
            if store.len() >= MAX_SELF_SIGNED_CACHE {
                store.remove(0);
            }
            store.push((actual_key, resolver.clone()));
            store.shrink_to_fit();

            Ok(resolver)
        }

        pub fn new_crt_key_resolver(
            crt: String,
            key: String,
            ocsp: Option<Vec<u8>>,
        ) -> Arc<AlwaysResolvesChain> {
            let cert = read_certificates(&crt).expect("failed to read certificate");
            let priv_key = read_private_key(&key).expect("failed to read private key");
            new_resolver(cert, &priv_key, ocsp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nop::NopAccept;

    #[test]
    fn rejects_mismatched_cert_and_key_and_bumps_generation_on_renewal() {
        install_provider();
        let dir = std::env::temp_dir().join(format!("kaminari-tls-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let ck1 = rcgen::generate_simple_self_signed(vec!["one.example.com".to_string()]).unwrap();
        let ck2 = rcgen::generate_simple_self_signed(vec!["two.example.com".to_string()]).unwrap();

        let crt_path = dir.join("server.crt");
        let key_path = dir.join("server.key");

        // 1. Mismatched cert1 + key2 must fail keys_match() without poisoning cache.
        std::fs::write(&crt_path, ck1.cert.pem()).unwrap();
        std::fs::write(&key_path, ck2.signing_key.serialize_pem()).unwrap();
        let mismatch = TlsAccept::try_new_shared(
            NopAccept {},
            TlsServerConf {
                crt: crt_path.to_string_lossy().into_owned(),
                key: key_path.to_string_lossy().into_owned(),
                ocsp: String::new(),
                server_name: String::new(),
                ktls: false,
            },
        );
        assert!(mismatch.is_err(), "mismatched cert and key must be rejected");

        // 2. Valid cert1 + key1 succeeds and caches same generation on repeated build.
        std::fs::write(&key_path, ck1.signing_key.serialize_pem()).unwrap();
        let conf = TlsServerConf {
            crt: crt_path.to_string_lossy().into_owned(),
            key: key_path.to_string_lossy().into_owned(),
            ocsp: String::new(),
            server_name: String::new(),
            ktls: false,
        };
        let ac1 = TlsAccept::try_new_shared(NopAccept {}, conf.clone()).unwrap();
        let ac1_cached = TlsAccept::try_new_shared(NopAccept {}, conf.clone()).unwrap();
        assert_eq!(ac1.cert_generation(), ac1_cached.cert_generation());

        // 3. Atomic renewal at the same path produces a strictly new generation.
        let crt_tmp = dir.join("server.crt.new");
        let key_tmp = dir.join("server.key.new");
        std::fs::write(&crt_tmp, ck2.cert.pem()).unwrap();
        std::fs::write(&key_tmp, ck2.signing_key.serialize_pem()).unwrap();
        std::fs::rename(&crt_tmp, &crt_path).unwrap();
        std::fs::rename(&key_tmp, &key_path).unwrap();
        let ac2 = TlsAccept::try_new_shared(NopAccept {}, conf).unwrap();
        assert_ne!(ac1.cert_generation(), ac2.cert_generation());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_oversized_tls_file_and_builds_fallible_client_verifier() {
        install_provider();
        let dir = std::env::temp_dir().join(format!(
            "kaminari-tls-oversize-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let big_crt = dir.join("big.crt");
        let tiny_key = dir.join("tiny.key");
        std::fs::write(&big_crt, vec![b'A'; 1024 * 1024 + 64]).unwrap();
        std::fs::write(&tiny_key, b"dummy").unwrap();

        let err = match TlsAccept::try_new_shared(
            NopAccept {},
            TlsServerConf {
                crt: big_crt.to_string_lossy().into_owned(),
                key: tiny_key.to_string_lossy().into_owned(),
                ocsp: String::new(),
                server_name: String::new(),
                ktls: false,
            },
        ) {
            Ok(_) => panic!("oversized TLS file must be rejected"),
            Err(e) => e,
        };
        assert!(
            err.contains("exceeds"),
            "unexpected error for oversized TLS file: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);

        // Verify fallible client verifier path for both verified and insecure modes (ktls=false).
        use crate::nop::NopConnect;
        let verified = TlsConnect::try_new_shared(
            NopConnect {},
            TlsClientConf {
                sni: "example.com".to_string(),
                alpn: vec![],
                insecure: false,
                early_data: false,
                ktls: false,
            },
        )
        .expect("verified client config should build without panic");
        assert!(!verified.ktls_enabled());

        let insecure = TlsConnect::try_new_shared(
            NopConnect {},
            TlsClientConf {
                sni: "example.com".to_string(),
                alpn: vec![],
                insecure: true,
                early_data: false,
                ktls: false,
            },
        )
        .expect("insecure client config should build without panic");
        assert!(!insecure.ktls_enabled());
    }
}
