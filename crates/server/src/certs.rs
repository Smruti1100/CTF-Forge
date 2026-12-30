//! Makes a private CA limited to this server's names, plus a server certificate.
//! The CA key is never written to disk, so nothing else can be signed with it.
use std::{error::Error, fs, net::IpAddr, path::Path};

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, KeyPair, KeyUsagePurpose, NameConstraints,
};
use time::{Duration, OffsetDateTime};

pub fn generate(dir: &Path, names: &[String]) -> Result<(), Box<dyn Error>> {
    if names.is_empty() {
        return Err("usage: ctf-forge-server gen-cert <server-ip-or-hostname>...".into());
    }
    if dir.join("ca.pem").exists() {
        return Err(format!("{} already has certificates; delete it to remake them", dir.display()).into());
    }
    let now = OffsetDateTime::now_utc();

    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::new(Vec::<String>::new())?;
    ca.distinguished_name.push(DnType::CommonName, "CTF Forge local CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.not_before = now - Duration::days(1);
    ca.not_after = now + Duration::days(820);
    let mut allowed = Vec::new();
    for n in names {
        allowed.push(match n.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix(ip.octets(), 32)),
            Ok(IpAddr::V6(ip)) => GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix(ip.octets(), 128)),
            Err(_) => GeneralSubtree::DnsName(n.clone()),
        });
    }
    // A constraint only restricts the name types it lists, so block the other type too.
    if !names.iter().any(|n| n.parse::<IpAddr>().is_err()) {
        allowed.push(GeneralSubtree::DnsName("invalid".into()));
    }
    if !names.iter().any(|n| n.parse::<IpAddr>().is_ok()) {
        allowed.push(GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix([0, 0, 0, 0], 32)));
    }
    ca.name_constraints = Some(NameConstraints { permitted_subtrees: allowed, excluded_subtrees: vec![] });
    let ca_cert = ca.self_signed(&ca_key)?;

    let key = KeyPair::generate()?;
    let mut leaf = CertificateParams::new(names.to_vec())?;
    leaf.distinguished_name.push(DnType::CommonName, "CTF Forge server");
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.use_authority_key_identifier_extension = true;
    leaf.not_before = now - Duration::days(1);
    leaf.not_after = now + Duration::days(820);
    let cert = leaf.signed_by(&key, &ca_cert, &ca_key)?;

    fs::create_dir_all(dir)?;
    fs::write(dir.join("ca.pem"), ca_cert.pem())?;
    fs::write(dir.join("server.pem"), cert.pem())?;
    write_private(&dir.join("server.key"), &key.serialize_pem())?;
    println!("Created certificates in {}. Install ca.pem on your client PC.", dir.display());
    Ok(())
}

fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(text.as_bytes())
}
