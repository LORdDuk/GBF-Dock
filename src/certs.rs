use crate::config::{is_asset_host, CA_NAME, LEGACY_CA_NAME};
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};
use time::{Duration as TimeDuration, OffsetDateTime};

pub struct CertAuthority {
    pub ca_der: Vec<u8>,
    pub ca_pem: Vec<u8>,
    ca_cert: Certificate,
    ca_key_pair: KeyPair,
    leaves: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for CertAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertAuthority")
            .field("ca_der_len", &self.ca_der.len())
            .finish()
    }
}

impl CertAuthority {
    pub fn load_or_generate(cert_dir: &Path) -> Result<Arc<Self>, String> {
        let cert_path = cert_dir.join("ca.crt");
        let key_path = cert_dir.join("ca.key");

        if !cert_path.exists() {
            generate_ca(&cert_path, &key_path)?;
        }

        let cert_pem_bytes =
            fs::read(&cert_path).map_err(|e| format!("读取根证书失败（{}）：{}", cert_path.display(), e))?;
        let key_pem_bytes =
            fs::read(&key_path).map_err(|e| format!("读取根证书私钥失败（{}）：{}", key_path.display(), e))?;

        let cert_pem_str = String::from_utf8(cert_pem_bytes.clone())
            .map_err(|e| format!("根证书 PEM 编码异常：{}", e))?;
        let key_pem_str = String::from_utf8(key_pem_bytes)
            .map_err(|e| format!("根证书私钥 PEM 编码异常：{}", e))?;

        let parsed_cert = pem::parse(&cert_pem_str).map_err(|e| format!("解析 ca.crt PEM 失败：{}", e))?;
        let ca_der = parsed_cert.into_contents();

        let parsed_key = pem::parse(&key_pem_str).map_err(|e| format!("解析 ca.key PEM 失败：{}", e))?;
        let pkcs8_pem = match parsed_key.tag() {
            "EC PRIVATE KEY" => {
                // Compatible with Go crypto/x509 MarshalECPrivateKey ("EC PRIVATE KEY")
                use p256::SecretKey;
                let sk = SecretKey::from_sec1_pem(&key_pem_str)
                    .map_err(|e| format!("解析 SEC1 EC 私钥失败：{}", e))?;
                sk.to_pkcs8_pem(LineEnding::LF)
                    .map_err(|e| format!("转换 PKCS#8 私钥失败：{}", e))?
                    .to_string()
            }
            "PRIVATE KEY" => key_pem_str,
            other => {
                return Err(format!("不支持的 ca.key 格式：{}（预期 EC PRIVATE KEY 或 PKCS#8 PRIVATE KEY）", other));
            }
        };

        let ca_key_pair =
            KeyPair::from_pem(&pkcs8_pem).map_err(|e| format!("加载 CA 密钥对失败：{}", e))?;

        let ca_params = CertificateParams::from_ca_cert_pem(&cert_pem_str)
            .map_err(|e| format!("解析 CA 证书参数失败：{}", e))?;
        let ca_cert = ca_params
            .self_signed(&ca_key_pair)
            .map_err(|e| format!("构建 CA 签发上下文失败：{}", e))?;

        Ok(Arc::new(Self {
            ca_der,
            ca_pem: cert_pem_bytes,
            ca_cert,
            ca_key_pair,
            leaves: RwLock::new(HashMap::new()),
        }))
    }

    pub fn leaf_for_host(&self, host: &str) -> Result<Arc<CertifiedKey>, String> {
        let key_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        {
            let rd = self.leaves.read().expect("leaves read lock");
            if let Some(ck) = rd.get(&key_host) {
                return Ok(Arc::clone(ck));
            }
        }

        let mut params = CertificateParams::new(vec![key_host.clone()])
            .map_err(|e| format!("构造终端证书参数失败：{}", e))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, key_host.clone());
        params.distinguished_name = dn;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::hours(1);
        params.not_after = now + TimeDuration::days(365);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let leaf_kp = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| format!("生成终端证书密钥失败：{}", e))?;
        let leaf_cert = params
            .signed_by(&leaf_kp, &self.ca_cert, &self.ca_key_pair)
            .map_err(|e| format!("签发终端证书失败：{}", e))?;

        let cert_der = CertificateDer::from(leaf_cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_kp.serialize_der()));
        let signing_key =
            any_supported_type(&key_der).map_err(|e| format!("转换签名私钥失败：{}", e))?;

        let ck = Arc::new(CertifiedKey::new(vec![cert_der], signing_key));
        let mut wr = self.leaves.write().expect("leaves write lock");
        let entry = wr.entry(key_host).or_insert_with(|| Arc::clone(&ck));
        Ok(Arc::clone(entry))
    }
}

fn generate_ca(cert_path: &Path, key_path: &Path) -> Result<(), String> {
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
        .map_err(|e| format!("生成 CA P-256 密钥失败：{}", e))?;

    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("创建 CA 参数失败：{}", e))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_NAME);
    dn.push(DnType::OrganizationName, "GBF-Dock (generated locally)");
    params.distinguished_name = dn;

    let now = OffsetDateTime::now_utc();
    params.not_before = now - TimeDuration::hours(1);
    params.not_after = now + TimeDuration::days(3650);
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![GeneralSubtree::DnsName("akamaized.net".to_string())],
        excluded_subtrees: Vec::new(),
    });

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("自签根证书失败：{}", e))?;

    if let Some(parent) = cert_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建证书目录失败：{}", e))?;
    }
    // Write private key before cert so ca.crt never exists without ca.key
    fs::write(key_path, key_pair.serialize_pem())
        .map_err(|e| format!("写入 ca.key 失败：{}", e))?;
    fs::write(cert_path, cert.pem()).map_err(|e| format!("写入 ca.crt 失败：{}", e))?;
    Ok(())
}

#[derive(Debug)]
pub struct AssetCertResolver {
    ca: Arc<CertAuthority>,
}

impl AssetCertResolver {
    pub fn new(ca: Arc<CertAuthority>) -> Self {
        Self { ca }
    }
}

impl ResolvesServerCert for AssetCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let sni = client_hello.server_name()?;
        if !is_asset_host(sni) {
            return None;
        }
        self.ca.leaf_for_host(sni).ok()
    }
}

#[allow(deprecated)]
pub fn build_mitm_server_config(ca: Arc<CertAuthority>) -> Result<Arc<rustls::ServerConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("配置 TLS 协议版本失败：{}", e))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AssetCertResolver::new(ca)));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

pub fn is_old_ca_der(current_ca_der: &[u8], candidate_der: &[u8]) -> bool {
    if candidate_der == current_ca_der {
        return false;
    }
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(candidate_der) else {
        return false;
    };
    let matched = cert.subject().iter_common_name().any(|attr| {
        attr.as_str()
            .is_ok_and(|cn| cn == CA_NAME || cn == LEGACY_CA_NAME)
    });
    matched
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::SecretKey;

    #[test]
    fn test_generate_load_sec1_and_sign_leaf() {
        let dir = std::env::temp_dir().join(format!("gbf-dock-cert-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ca1 = CertAuthority::load_or_generate(&dir).unwrap();
        let leaf = ca1
            .leaf_for_host("prd-game-a-granbluefantasy.akamaized.net")
            .unwrap();
        assert!(!leaf.cert.is_empty());

        // Check NameConstraints exist on generated CA
        let (_, parsed) = x509_parser::parse_x509_certificate(&ca1.ca_der).unwrap();
        assert!(parsed.is_ca());
        let has_nc = parsed
            .extensions()
            .iter()
            .any(|ext| ext.oid.to_id_string() == "2.5.29.30");
        assert!(has_nc, "CA must embed RFC 5280 NameConstraints extension");

        // Now overwrite ca.key with a Go-style SEC1 ("BEGIN EC PRIVATE KEY") and re-generate matching cert
        let dir_sec1 = dir.join("sec1");
        fs::create_dir_all(&dir_sec1).unwrap();
        let mut rng_buf = [0u8; 32];
        // deterministic non-zero valid scalar for P-256 test
        rng_buf[31] = 7;
        let sk = SecretKey::from_slice(&rng_buf).unwrap();
        let sec1_pem = sk.to_sec1_pem(LineEnding::LF).unwrap().to_string();
        assert!(sec1_pem.contains("BEGIN EC PRIVATE KEY"));

        let pkcs8_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
        let kp = KeyPair::from_pem(&pkcs8_pem).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, CA_NAME);
        params.distinguished_name = dn;
        let cert = params.self_signed(&kp).unwrap();
        fs::write(dir_sec1.join("ca.key"), &sec1_pem).unwrap();
        fs::write(dir_sec1.join("ca.crt"), cert.pem()).unwrap();

        let ca2 = CertAuthority::load_or_generate(&dir_sec1).unwrap();
        assert!(ca2
            .leaf_for_host("prd-game-a1-granbluefantasy.akamaized.net")
            .is_ok());
        assert!(is_old_ca_der(&ca1.ca_der, &ca2.ca_der));
        assert!(!is_old_ca_der(&ca1.ca_der, &ca1.ca_der));

        let _ = fs::remove_dir_all(&dir);
    }
}
