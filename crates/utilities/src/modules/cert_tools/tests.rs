//! Tests de « Outils de certificats » : noms, création (certificat auto-signé, demande CSR), écriture des fichiers sans rien écraser,
//! lecture (PEM, DER, chaînes, clés privées jamais affichées), remarques et erreurs. Aucun accès au réseau.

use std::fs;
use std::path::{Path, PathBuf};

use multitool_core::{with_lang, Input, Lang, Output, Utility};
use rcgen::{CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, SanType};
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use super::fixtures::*;
use super::make::{self, KeyKind, Params};
use super::names::{self, Name};
use super::read::{self, Block, Loaded};
use super::view;
use super::*;

/// 2026-12-27 00:00:00 UTC : les certificats d'essai (début le 2026-12-26 09:08:51) sont alors valables, `LEAF_PEM` encore 89 jours.
const NOW: i64 = 1_798_329_600;

// ---------------------------------------------------------------------------------------------------------------------------
// Outils

/// Dossier de travail effacé à la fin du test (même en cas d'échec).
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let path = std::env::temp_dir().join(format!("mt-cert-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names_of(text: &str) -> Vec<Name> {
    names::parse(text).unwrap().0
}

fn params(text: &str, key: KeyKind) -> Params {
    Params { names: names_of(text), organization: String::new(), country: String::new(), days: 30, key }
}

fn der_of_pem(pem: &str) -> Vec<u8> {
    Pem::iter_from_buffer(pem.as_bytes()).next().unwrap().unwrap().contents
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

fn value(output: &Output, label: &str) -> String {
    output.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_else(|| panic!("ligne « {label} » absente : {:?}", output.table))
}

fn has_label(output: &Output, label: &str) -> bool {
    output.table.iter().any(|e| e.label == label)
}

/// Valeur d'une propriété du bloc `block` dans le tableau d'une lecture.
fn prop(output: &Output, block: &str, property: &str) -> String {
    let grid = output.grid.as_ref().expect("tableau");
    grid.rows.iter().find(|r| r[0] == block && r[1] == property).map(|r| r[2].clone()).unwrap_or_else(|| panic!("« {block} » / « {property} » absent : {:?}", grid.rows))
}

fn has_prop(output: &Output, block: &str, property: &str) -> bool {
    output.grid.as_ref().is_some_and(|g| g.rows.iter().any(|r| r[0] == block && r[1] == property))
}

fn read_text(data: &[u8]) -> Output {
    let loaded = read::parse_bytes(data).expect("fichier lisible");
    view::render_read(&loaded, "essai", NOW)
}

/// Certificat DER fabriqué avec des dates et des noms choisis.
fn custom_cert(from: i64, to: i64, sans: &[&str], ca: bool) -> Vec<u8> {
    let mut p = CertificateParams::default();
    p.not_before = ::time::OffsetDateTime::from_unix_timestamp(from).unwrap();
    p.not_after = ::time::OffsetDateTime::from_unix_timestamp(to).unwrap();
    p.subject_alt_names = sans.iter().map(|s| SanType::DnsName((*s).try_into().unwrap())).collect();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, "essai.exemple.fr");
    p.is_ca = if ca { IsCa::Ca(rcgen::BasicConstraints::Unconstrained) } else { IsCa::ExplicitNoCa };
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    p.self_signed(&key).unwrap().der().to_vec()
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn pem_block(label: &str, der: &[u8]) -> String {
    let body = base64(der);
    let lines: Vec<&str> = body.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

// ---------------------------------------------------------------------------------------------------------------------------
// Noms

#[test]
fn names_are_split_on_every_separator_and_deduplicated() {
    let names = names_of("Serveur.Exemple.fr, api.exemple.fr;\n  mail.exemple.fr  serveur.exemple.fr\r\n\"api.exemple.fr\"");
    let texts: Vec<String> = names.iter().map(Name::text).collect();
    assert_eq!(texts, ["serveur.exemple.fr", "api.exemple.fr", "mail.exemple.fr"]);
}

#[test]
fn an_empty_text_gives_no_name() {
    assert!(names::parse("  \n ,; ").unwrap().0.is_empty());
}

#[test]
fn a_trailing_dot_is_removed() {
    assert_eq!(names_of("exemple.fr.")[0].text(), "exemple.fr");
}

#[test]
fn ip_addresses_are_recognised_with_or_without_brackets() {
    let names = names_of("192.0.2.1 [2001:db8::1] ::1 2001:DB8:0:0:0:0:0:2");
    assert_eq!(names.len(), 4);
    assert!(names.iter().all(|n| matches!(n, Name::Ip(_))));
    assert_eq!(names[1].text(), "2001:db8::1");
    assert_eq!(names[3].text(), "2001:db8::2");
}

#[test]
fn a_number_that_is_not_an_ip_address_is_refused() {
    for bad in ["999.1.1.1", "192.168.1", "192.168.01.1", "123", "1.2.3.4.5"] {
        assert!(names::parse(bad).is_err(), "{bad} devrait être refusé");
    }
}

#[test]
fn a_wildcard_is_only_accepted_at_the_start() {
    assert_eq!(names_of("*.Exemple.fr")[0].text(), "*.exemple.fr");
    for bad in ["*", "*.", "a.*.fr", "www.*", "*exemple.fr", "**.exemple.fr", "*.*.exemple.fr"] {
        let error = names::parse(bad).expect_err(bad);
        assert!(error.contains("joker"), "{bad} : le message doit parler du joker : {error}");
    }
}

#[test]
fn an_international_name_is_converted_and_reported() {
    let (names, converted) = names::parse("bücher.example").unwrap();
    assert_eq!(names[0].text(), "xn--bcher-kva.example");
    assert_eq!(converted, ["bücher.example → xn--bcher-kva.example"]);
    assert!(names::parse("exemple.fr").unwrap().1.is_empty());
}

#[test]
fn malformed_domain_names_are_refused_with_a_reason() {
    let long_label = format!("{}.fr", "a".repeat(64));
    let long_name = format!("{}.fr", ["abcdefghi"; 30].join("."));
    for bad in ["-a.fr", "a-.fr", "a..fr", ".fr", "a b!.fr", "a/b.fr", "a:b.fr", long_label.as_str(), long_name.as_str(), "exemple.fr/x", "é\u{0}a.fr"] {
        let error = names::parse(bad).expect_err(bad);
        assert!(error.contains("refusé"), "{bad} : {error}");
    }
    assert!(names::parse(&"a".repeat(63)).is_ok(), "63 caractères : permis");
    assert!(names::parse("sous_domaine.exemple.fr").is_ok(), "le souligné est admis");
}

#[test]
fn a_name_of_253_characters_is_the_limit() {
    let name = |last: usize| format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(last));
    assert_eq!(name(61).len(), 253);
    assert!(names::parse(&name(61)).is_ok(), "253 caractères : permis");
    assert_eq!(name(62).len(), 254);
    assert!(names::parse(&name(62)).is_err(), "254 caractères : refusé");
    // Le joker « *. » compte dans la longueur.
    assert_eq!(format!("*.{}", name(59)).len(), 253);
    assert!(names::parse(&format!("*.{}", name(59))).is_ok());
    assert!(names::parse(&format!("*.{}", name(60))).is_err(), "avec le joker : 254 caractères");
}

#[test]
fn at_most_one_hundred_names() {
    let hundred: Vec<String> = (0..100).map(|i| format!("h{i}.exemple.fr")).collect();
    assert_eq!(names::parse(&hundred.join(" ")).unwrap().0.len(), 100);
    let more: Vec<String> = (0..101).map(|i| format!("h{i}.exemple.fr")).collect();
    assert!(names::parse(&more.join(" ")).is_err());
}

#[test]
fn the_common_name_is_the_first_name_and_at_most_64_characters() {
    let names = names_of("a.exemple.fr b.exemple.fr");
    assert_eq!(names::common_name(&names).unwrap(), "a.exemple.fr");
    let sixty_four = format!("{}.fr", "a".repeat(61));
    assert_eq!(sixty_four.len(), 64);
    assert!(names::common_name(&names_of(&sixty_four)).is_ok());
    let sixty_five = format!("{}.fr", "a".repeat(62));
    assert!(names::common_name(&names_of(&sixty_five)).is_err());
    assert!(names::common_name(&names_of(&format!("court.fr {sixty_five}"))).is_ok(), "seul le premier nom est limité");
}

#[test]
fn file_stems_are_safe() {
    assert_eq!(names::file_stem("serveur.exemple.fr"), "serveur.exemple.fr");
    assert_eq!(names::file_stem("*.exemple.fr"), "wildcard.exemple.fr");
    assert_eq!(names::file_stem("2001:db8::1"), "2001_db8__1");
    assert_eq!(names::file_stem("../../etc/passwd"), "etc_passwd");
    assert_eq!(names::file_stem("a\\b:c*d?e\"f<g>h|i"), "a_b_c_d_e_f_g_h_i");
    assert_eq!(names::file_stem("  "), "certificat");
    assert_eq!(names::file_stem("..."), "certificat");
    assert_eq!(names::file_stem("Mon certificat é"), "Mon_certificat");
    assert_eq!(names::file_stem("é-x é"), "x", "ni début en « - » ni souligné ou point aux extrémités");
    assert_eq!(names::file_stem("-rf"), "rf");
    assert_eq!(names::file_stem(&"a".repeat(200)).len(), 80);
    for reserved in ["con", "NUL", "com1", "lpt9", "Aux.exemple", "prn.crt"] {
        assert!(names::file_stem(reserved).starts_with('_'), "{reserved} est réservé par Windows");
    }
    assert_eq!(names::file_stem("console"), "console", "« console » n'est pas réservé");
    assert_eq!(names::file_stem("com10"), "com10");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Création : certificat auto-signé

fn parse_cert(der: &[u8]) -> X509Certificate<'_> {
    parse_x509_certificate(der).expect("certificat lisible").1
}

fn san_of(cert: &X509Certificate) -> Vec<String> {
    let san = cert.subject_alternative_name().unwrap().expect("SAN").value;
    san.general_names
        .iter()
        .map(|n| match n {
            GeneralName::DNSName(d) => format!("dns:{d}"),
            GeneralName::IPAddress(b) if b.len() == 4 => format!("ip:{}", std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3])),
            GeneralName::IPAddress(b) => format!("ip6:{}", std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*b).unwrap())),
            other => format!("{other}"),
        })
        .collect()
}

#[test]
fn a_self_signed_certificate_has_the_expected_content() {
    let mut p = params("serveur.exemple.fr *.exemple.fr 192.0.2.10 2001:db8::1", KeyKind::P256);
    p.organization = "Exemple SARL".into();
    p.country = "fr".into();
    p.days = 90;
    let made = make::self_signed(&p, NOW).unwrap();
    let der = der_of_pem(&made.public_pem);
    assert_eq!(der, made.public_der);
    let cert = parse_cert(&der);
    assert_eq!(cert.subject().to_string(), "C=FR, O=Exemple SARL, CN=serveur.exemple.fr");
    assert_eq!(cert.subject(), cert.issuer());
    assert_eq!(san_of(&cert), ["dns:serveur.exemple.fr", "dns:*.exemple.fr", "ip:192.0.2.10", "ip6:2001:db8::1"]);
    assert_eq!(cert.validity().not_before.timestamp(), NOW - 3600);
    assert_eq!(cert.validity().not_after.timestamp(), NOW + 90 * 86_400);
    assert_eq!(cert.version(), X509Version::V3);
    assert!(!cert.is_ca());
    let ku = cert.key_usage().unwrap().expect("usages").value;
    assert!(ku.digital_signature() && !ku.key_cert_sign() && !ku.key_encipherment());
    let eku = cert.extended_key_usage().unwrap().expect("usages étendus").value;
    assert!(eku.server_auth && !eku.client_auth && !eku.any);
    cert.verify_signature(None).expect("signature valide avec sa propre clé");
}

#[test]
fn the_country_is_a_printable_string_in_capitals() {
    let mut p = params("a.exemple.fr", KeyKind::P256);
    p.country = "be".into();
    let made = make::self_signed(&p, NOW).unwrap();
    let cert = parse_cert(&made.public_der);
    let country = cert.subject().iter_country().next().unwrap();
    assert_eq!(country.as_str().unwrap(), "BE");
    assert_eq!(country.attr_value().header.tag(), x509_parser::asn1_rs::Tag::PrintableString);
}

#[test]
fn every_key_kind_gives_a_certificate_and_a_matching_private_key() {
    for (kind, description, oid) in [(KeyKind::P256, "ECDSA P-256", "1.2.840.10045.4.3.2"), (KeyKind::P384, "ECDSA P-384", "1.2.840.10045.4.3.3"), (KeyKind::Ed25519, "Ed25519", "1.3.101.112")] {
        let made = make::self_signed(&params("a.exemple.fr", kind), NOW).unwrap();
        let cert = parse_cert(&made.public_der);
        assert_eq!(crate::modules::tls_cert::key_description(cert.public_key()), description);
        assert_eq!(cert.signature_algorithm.algorithm.to_id_string(), oid);
        cert.verify_signature(None).unwrap_or_else(|e| panic!("{description} : {e}"));
        // La clé privée écrite correspond à la clé publique du certificat.
        let key = KeyPair::from_pem(&made.key_pem).unwrap();
        assert_eq!(rcgen::PublicKeyData::der_bytes(&key), &cert.public_key().subject_public_key.data[..], "{description}");
        assert!(made.key_pem.starts_with("-----BEGIN PRIVATE KEY-----"), "PKCS#8");
    }
}

#[test]
fn a_random_draw_becomes_a_positive_serial_without_a_leading_zero() {
    assert_eq!(make::serial_bytes([0x00; 16])[0], 0x01);
    assert_eq!(make::serial_bytes([0xff; 16])[0], 0x7f);
    assert_eq!(make::serial_bytes([0x80; 16])[0], 0x01);
    assert_eq!(make::serial_bytes([0x42; 16])[0], 0x43);
    let mut mixed = [0u8; 16];
    for (i, b) in mixed.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    let out = make::serial_bytes(mixed);
    assert_eq!(out[1..], mixed[1..], "seul le premier octet change");
}

#[test]
fn serial_numbers_are_random_positive_and_sixteen_bytes() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..20 {
        let made = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
        let cert = parse_cert(&made.public_der);
        let serial = cert.raw_serial();
        assert_eq!(serial.len(), 16, "pas d'octet nul de tête : le bit de poids fort reste à 0 et le premier octet n'est pas nul");
        assert!(serial[0] & 0x80 == 0 && serial[0] != 0);
        assert!(seen.insert(serial.to_vec()), "numéro de série répété");
    }
}

#[test]
fn two_certificates_never_share_a_key() {
    let a = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    let b = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    assert_ne!(a.key_pem, b.key_pem);
    assert_ne!(a.public_der, b.public_der);
}

#[test]
fn organization_and_country_are_checked() {
    let mut p = params("a.exemple.fr", KeyKind::P256);
    p.organization = "x".repeat(65);
    assert!(make::self_signed(&p, NOW).is_err());
    p.organization = "x".repeat(64);
    assert!(make::self_signed(&p, NOW).is_ok());
    p.organization = "Ligne\nDeux".into();
    assert!(make::self_signed(&p, NOW).is_err());
    p.organization = "  Exemple  ".into();
    let cert_der = make::self_signed(&p, NOW).unwrap().public_der;
    assert_eq!(parse_cert(&cert_der).subject().iter_organization().next().unwrap().as_str().unwrap(), "Exemple");
    p.organization = String::new();
    for bad in ["F", "FRA", "F1", "é", "1 "] {
        p.country = bad.into();
        assert!(make::self_signed(&p, NOW).is_err(), "pays {bad:?}");
    }
    p.country = String::new();
    let no_extras = make::self_signed(&p, NOW).unwrap().public_der;
    let cert = parse_cert(&no_extras);
    assert!(cert.subject().iter_organization().next().is_none() && cert.subject().iter_country().next().is_none());
}

#[test]
fn ip_only_certificates_have_a_numeric_common_name() {
    let made = make::self_signed(&params("192.0.2.5", KeyKind::P256), NOW).unwrap();
    let cert = parse_cert(&made.public_der);
    assert_eq!(cert.subject().iter_common_name().next().unwrap().as_str().unwrap(), "192.0.2.5");
    assert_eq!(san_of(&cert), ["ip:192.0.2.5"]);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Création : demande de certificat

#[test]
fn a_request_carries_the_names_and_a_valid_signature() {
    let mut p = params("api.exemple.fr mail.exemple.fr 192.0.2.7", KeyKind::P384);
    p.organization = "Exemple SARL".into();
    let made = make::csr(&p).unwrap();
    assert!(made.public_pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    let (_, csr) = X509CertificationRequest::from_der(&made.public_der).unwrap();
    csr.verify_signature().expect("signature de la demande");
    assert_eq!(csr.certification_request_info.subject.to_string(), "O=Exemple SARL, CN=api.exemple.fr");
    let mut san = Vec::new();
    for ext in csr.requested_extensions().expect("extensions") {
        if let ParsedExtension::SubjectAlternativeName(s) = ext {
            san.extend(s.general_names.iter().map(|n| format!("{n}")));
        }
    }
    assert_eq!(san.len(), 3);
    assert!(san[0].contains("api.exemple.fr") && san[1].contains("mail.exemple.fr"));
    let key = KeyPair::from_pem(&made.key_pem).unwrap();
    assert_eq!(rcgen::PublicKeyData::der_bytes(&key), &csr.certification_request_info.subject_pki.subject_public_key.data[..]);
}

#[test]
fn a_request_for_each_key_kind_verifies() {
    for kind in [KeyKind::P256, KeyKind::P384, KeyKind::Ed25519] {
        let made = make::csr(&params("a.exemple.fr", kind)).unwrap();
        let (_, csr) = X509CertificationRequest::from_der(&made.public_der).unwrap();
        csr.verify_signature().unwrap_or_else(|e| panic!("{kind:?} : {e}"));
    }
}

#[test]
fn key_kinds_are_parsed_from_their_ids() {
    assert_eq!(KeyKind::from_id(""), Some(KeyKind::P256));
    assert_eq!(KeyKind::from_id("p256"), Some(KeyKind::P256));
    assert_eq!(KeyKind::from_id("p384"), Some(KeyKind::P384));
    assert_eq!(KeyKind::from_id("ed25519"), Some(KeyKind::Ed25519));
    assert_eq!(KeyKind::from_id("rsa"), None);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Écriture des fichiers

#[test]
fn free_pair_never_picks_an_existing_name() {
    let dir = Dir::new("free-pair");
    let (public, key) = make::free_pair(dir.path(), "a.exemple.fr", "crt");
    assert_eq!(public, dir.path().join("a.exemple.fr.crt"));
    assert_eq!(key, dir.path().join("a.exemple.fr.key"));
    fs::write(&public, "x").unwrap();
    let (public2, key2) = make::free_pair(dir.path(), "a.exemple.fr", "crt");
    assert_eq!(public2, dir.path().join("a.exemple.fr (2).crt"));
    assert_eq!(key2, dir.path().join("a.exemple.fr (2).key"));
    // Une clé déjà là suffit à écarter le nom, même sans certificat.
    fs::write(dir.path().join("a.exemple.fr (2).key"), "x").unwrap();
    assert_eq!(make::free_pair(dir.path(), "a.exemple.fr", "crt").0, dir.path().join("a.exemple.fr (3).crt"));
    // Un fichier « .part » d'une écriture en cours compte aussi.
    fs::write(dir.path().join("a.exemple.fr (3).crt.part"), "x").unwrap();
    assert_eq!(make::free_pair(dir.path(), "a.exemple.fr", "crt").0, dir.path().join("a.exemple.fr (4).crt"));
}

#[test]
fn write_pair_writes_both_files_and_leaves_no_part_file() {
    let dir = Dir::new("write-pair");
    let made = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    let (public, key) = make::write_pair(dir.path(), "a.exemple.fr", "crt", &made).unwrap();
    assert_eq!(fs::read_to_string(&public).unwrap(), made.public_pem);
    assert_eq!(fs::read_to_string(&key).unwrap(), made.key_pem);
    assert_eq!(dir.files(), ["a.exemple.fr.crt", "a.exemple.fr.key"]);
}

#[cfg(unix)]
#[test]
fn the_private_key_file_is_only_readable_by_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Dir::new("key-mode");
    let made = make::csr(&params("a.exemple.fr", KeyKind::P256)).unwrap();
    let (public, key) = make::write_pair(dir.path(), "a", "csr", &made).unwrap();
    assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    assert_ne!(fs::metadata(&public).unwrap().permissions().mode() & 0o004, 0, "la demande, elle, est publique");
}

#[test]
fn write_pair_does_not_touch_existing_files() {
    let dir = Dir::new("no-overwrite");
    fs::write(dir.path().join("a.crt"), "ancien certificat").unwrap();
    fs::write(dir.path().join("a.key"), "ancienne clé").unwrap();
    let made = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    let (public, key) = make::write_pair(dir.path(), "a", "crt", &made).unwrap();
    assert_eq!(fs::read_to_string(dir.path().join("a.crt")).unwrap(), "ancien certificat");
    assert_eq!(fs::read_to_string(dir.path().join("a.key")).unwrap(), "ancienne clé");
    assert!(public.ends_with("a (2).crt") && key.ends_with("a (2).key"));
}

#[test]
fn write_pair_refuses_a_missing_folder() {
    let dir = Dir::new("missing-folder");
    let made = make::csr(&params("a.exemple.fr", KeyKind::P256)).unwrap();
    let error = make::write_pair(&dir.path().join("absent"), "a", "csr", &made).unwrap_err();
    assert!(error.contains("n'existe pas"), "{error}");
    let file = dir.path().join("fichier");
    fs::write(&file, "x").unwrap();
    assert!(make::write_pair(&file, "a", "csr", &made).is_err(), "un fichier n'est pas un dossier");
    assert_eq!(dir.files(), ["fichier"]);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lecture : fichiers de certificats

#[test]
fn a_chain_is_read_certificate_by_certificate() {
    let out = read_text(format!("{LEAF_PEM}{CA_PEM}").as_bytes());
    assert_eq!(value(&out, "Format"), "PEM");
    assert_eq!(value(&out, "Contenu"), "2 certificat(s)");
    let c1 = "Certificat 1";
    assert_eq!(prop(&out, c1, "Sujet"), "CN=www.exemple.fr");
    assert_eq!(prop(&out, c1, "Émetteur"), "CN=Autorite Demo, O=Demo");
    assert_eq!(prop(&out, c1, "Nature"), "certificat d'utilisateur final (serveur, client…)");
    assert_eq!(prop(&out, c1, "Noms alternatifs (SAN)"), "www.exemple.fr, exemple.fr, e-mail: contact@exemple.fr, URI: https://exemple.fr/x, 203.0.113.7");
    assert_eq!(prop(&out, c1, "Clé publique"), "RSA 2048 bits");
    assert_eq!(prop(&out, c1, "Signature"), "RSA avec SHA-256");
    assert_eq!(prop(&out, c1, "Usages de la clé"), "signature numérique, chiffrement de clé");
    assert_eq!(prop(&out, c1, "Usages étendus"), "authentification de serveur, authentification de client");
    assert_eq!(prop(&out, c1, "Empreinte SHA-256"), LEAF_SHA256);
    assert_eq!(prop(&out, c1, "Valable à partir du"), "2026-12-26 09:08:51 UTC");
    assert_eq!(prop(&out, c1, "Valable jusqu'au"), "2027-03-26 09:08:51 UTC (valable encore 89 jours)");
    assert_eq!(prop(&out, c1, "Durée de validité"), "90 jours");
    assert_eq!(prop(&out, c1, "Numéro de série"), "5B:C2:E8:DD:B6:1A:43:3B:DE:32:9A:26:7C:89:6D:42:1D:7F:B8:9A");
    assert_eq!(prop(&out, c1, "Signature vérifiée"), "oui, par le certificat suivant du fichier");
    let c2 = "Certificat 2";
    assert_eq!(prop(&out, c2, "Nature"), "autorité de certification (CA)");
    assert_eq!(prop(&out, c2, "Contrainte de base"), "autorité de certification, longueur de chaîne maximale 0");
    assert_eq!(prop(&out, c2, "Usages de la clé"), "signature de certificats, signature de listes de révocation");
    assert_eq!(prop(&out, c2, "Empreinte SHA-256"), CA_SHA256);
    assert_eq!(prop(&out, c2, "Signature vérifiée"), "oui, par sa propre clé");
    assert_eq!(prop(&out, c2, "Valable jusqu'au"), "2036-12-23 09:08:51 UTC (valable encore 3649 jours)");
    assert!(!has_prop(&out, c2, "Noms alternatifs (SAN)"));
}

#[test]
fn fingerprints_match_an_independent_computation() {
    let out = read_text(LEAF_PEM.as_bytes());
    assert_eq!(prop(&out, "Certificat 1", "Empreinte SHA-256"), sha256_hex(&der_of_pem(LEAF_PEM)));
    assert_eq!(prop(&out, "Certificat 1", "Empreinte SHA-1"), "97:1A:28:2A:21:B7:F1:38:D7:FA:08:AF:61:0A:8F:B6:86:37:B0:94", "relevée avec openssl x509 -fingerprint -sha1");
}

#[test]
fn the_summary_names_the_first_expiry() {
    let out = read_text(format!("{LEAF_PEM}{CA_PEM}").as_bytes());
    assert_eq!(value(&out, "Expiration du premier certificat"), "2027-03-26 (valable encore 89 jours)");
    assert_eq!(value(&out, "Fichier"), "essai");
}

#[test]
fn a_weak_obsolete_certificate_is_flagged() {
    let out = read_text(OLD_PEM.as_bytes());
    assert_eq!(prop(&out, "Certificat 1", "Signature"), "RSA avec SHA-1 (obsolète)");
    assert_eq!(prop(&out, "Certificat 1", "Clé publique"), "RSA 1024 bits");
    assert_eq!(prop(&out, "Certificat 1", "Empreinte SHA-256"), OLD_SHA256);
    assert!(out.text.contains("Certificat 1 : signature avec un algorithme obsolète (SHA-1 ou MD5)."), "{}", out.text);
    assert!(out.text.contains("Certificat 1 : clé RSA de moins de 2048 bits : trop faible."), "{}", out.text);
    assert_eq!(value(&out, "Remarques"), "2");
    assert_eq!(value(&out, "Expiration du premier certificat"), "2027-01-25 (expire dans 29 jours : à renouveler bientôt)");
    assert_eq!(prop(&out, "Certificat 1", "Signature vérifiée"), "oui, par sa propre clé");
}

#[test]
fn only_sha1_and_md5_signatures_are_obsolete() {
    assert!(read::obsolete_signature("1.2.840.113549.1.1.5"), "RSA avec SHA-1");
    assert!(read::obsolete_signature("1.2.840.113549.1.1.4"), "RSA avec MD5");
    for modern in ["1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.3.101.112", "1.2.840.113549.1.1.10"] {
        assert!(!read::obsolete_signature(modern), "{modern}");
    }
    // Les noms affichés et la remarque s'accordent : ceux que `signature_name` dit obsolètes sont ceux de la remarque.
    for oid in ["1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.11", "1.2.840.10045.4.3.2"] {
        assert_eq!(crate::modules::tls_cert::signature_name(oid).contains("obsolète"), read::obsolete_signature(oid), "{oid}");
    }
}

#[test]
fn a_2048_bit_key_and_a_sha256_signature_raise_no_remark() {
    let out = read_text(format!("{LEAF_PEM}{CA_PEM}").as_bytes());
    assert_eq!(value(&out, "Remarques"), "0");
    assert!(!out.text.contains("Certificat 1 :"), "{}", out.text);
}

#[test]
fn expired_and_not_yet_valid_certificates_are_flagged() {
    let expired = custom_cert(NOW - 400 * 86_400, NOW - 35 * 86_400, &["a.exemple.fr"], false);
    let out = read_text(&expired);
    assert!(out.text.contains("Certificat 1 : expiré."), "{}", out.text);
    assert!(prop(&out, "Certificat 1", "Valable jusqu'au").ends_with("(expiré depuis 35 jour(s))"), "{}", prop(&out, "Certificat 1", "Valable jusqu'au"));
    let future = custom_cert(NOW + 10 * 86_400, NOW + 100 * 86_400, &["a.exemple.fr"], false);
    let out = read_text(&future);
    assert!(out.text.contains("Certificat 1 : pas encore valable (début le 2027-01-06)."), "{}", out.text);
    let fine = custom_cert(NOW - 86_400, NOW + 100 * 86_400, &["a.exemple.fr"], false);
    assert!(!read_text(&fine).text.contains("expiré"));
}

#[test]
fn the_validity_limits_themselves_are_still_valid() {
    // Un certificat est valable de son début à sa fin inclus (RFC 5280, 4.1.2.5).
    let last_second = read_text(&custom_cert(NOW - 86_400, NOW, &["a.exemple.fr"], false));
    assert!(!last_second.text.contains("expiré"), "{}", last_second.text);
    assert!(prop(&last_second, "Certificat 1", "Valable jusqu'au").ends_with("(expire aujourd'hui)"));
    let after = read_text(&custom_cert(NOW - 86_400, NOW - 1, &["a.exemple.fr"], false));
    assert!(after.text.contains("expiré."), "{}", after.text);
    let first_second = read_text(&custom_cert(NOW, NOW + 86_400, &["a.exemple.fr"], false));
    assert!(!first_second.text.contains("pas encore valable"), "{}", first_second.text);
    let before = read_text(&custom_cert(NOW + 1, NOW + 86_400, &["a.exemple.fr"], false));
    assert!(before.text.contains("pas encore valable"), "{}", before.text);
}

#[test]
fn the_signature_verdict_is_exposed_for_certificates_and_requests() {
    let made = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    assert_eq!(read::describe_cert(&made.public_der, None, NOW).unwrap().signature_ok, Some(true));
    let mut bad = made.public_der.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(read::describe_cert(&bad, None, NOW).unwrap().signature_ok, Some(false));
    let leaf = der_of_pem(LEAF_PEM);
    assert_eq!(read::describe_cert(&leaf, None, NOW).unwrap().signature_ok, None, "émetteur absent : pas de verdict");
    assert_eq!(read::describe_cert(&leaf, Some(&der_of_pem(CA_PEM)), NOW).unwrap().signature_ok, Some(true));
    let csr = make::csr(&params("a.exemple.fr", KeyKind::P256)).unwrap();
    assert_eq!(read::describe_csr(&csr.public_der).unwrap().signature_ok, Some(true));
    let mut bad_csr = csr.public_der.clone();
    *bad_csr.last_mut().unwrap() ^= 1;
    assert_eq!(read::describe_csr(&bad_csr).unwrap().signature_ok, Some(false));
}

#[test]
fn an_end_certificate_without_alternative_names_is_flagged_but_a_ca_is_not() {
    let out = read_text(&custom_cert(NOW - 86_400, NOW + 86_400 * 100, &[], false));
    assert!(out.text.contains("aucun nom alternatif (SAN)"), "{}", out.text);
    assert!(out.text.contains("Chrome") && out.text.contains("Firefox"));
    let ca = read_text(&custom_cert(NOW - 86_400, NOW + 86_400 * 100, &[], true));
    assert!(!ca.text.contains("aucun nom alternatif"), "{}", ca.text);
    let with_names = read_text(&custom_cert(NOW - 86_400, NOW + 86_400 * 100, &["a.exemple.fr"], false));
    assert!(!with_names.text.contains("aucun nom alternatif"));
}

#[test]
fn a_tampered_signature_is_detected() {
    let made = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    let mut der = made.public_der.clone();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    assert!(parse_x509_certificate(&der).is_ok(), "toujours lisible : seule la signature a changé");
    let out = read_text(&der);
    assert_eq!(prop(&out, "Certificat 1", "Signature vérifiée"), "NON, la signature ne correspond pas (par sa propre clé)");
    assert!(out.text.contains("la signature est invalide"), "{}", out.text);
    let genuine = read_text(&made.public_der);
    assert_eq!(prop(&genuine, "Certificat 1", "Signature vérifiée"), "oui, par sa propre clé");
}

#[test]
fn a_tampered_body_is_detected_too() {
    let made = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    let mut der = made.public_der.clone();
    // Dernière occurrence : le nom alternatif (l'émetteur et le sujet, avant, restent identiques : le certificat reste auto-signé).
    let at = der.windows(12).rposition(|w| w == b"a.exemple.fr").expect("le nom est dans le certificat");
    der[at] = b'b';
    let out = read_text(&der);
    assert!(prop(&out, "Certificat 1", "Signature vérifiée").starts_with("NON"), "{}", prop(&out, "Certificat 1", "Signature vérifiée"));
}

#[test]
fn the_next_certificate_is_used_only_when_it_is_the_issuer() {
    // Deux certificats sans lien dans le même fichier : pas de fausse alerte, juste « non vérifiable ».
    let a = make::self_signed(&params("a.exemple.fr", KeyKind::P256), NOW).unwrap();
    let b = make::self_signed(&params("b.exemple.fr", KeyKind::P256), NOW).unwrap();
    let out = read_text(format!("{}{}", LEAF_PEM, a.public_pem).as_bytes());
    assert_eq!(prop(&out, "Certificat 1", "Signature vérifiée"), "non vérifiable : le certificat de l'émetteur ne suit pas dans le fichier");
    assert!(!out.text.contains("signature est invalide"), "{}", out.text);
    let both = read_text(format!("{}{}", a.public_pem, b.public_pem).as_bytes());
    assert_eq!(prop(&both, "Certificat 1", "Signature vérifiée"), "oui, par sa propre clé");
    assert_eq!(prop(&both, "Certificat 2", "Signature vérifiée"), "oui, par sa propre clé");
}

#[test]
fn a_certificate_followed_by_a_wrong_issuer_with_the_right_name_is_flagged() {
    // La signature ne vient pas de la clé du certificat suivant, même si son nom est celui de l'émetteur annoncé.
    let ca_der = der_of_pem(CA_PEM);
    let fake_ca = {
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, "Autorite Demo");
        p.distinguished_name.push(DnType::OrganizationName, "Demo");
        p.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        p.self_signed(&key).unwrap().pem()
    };
    let out = read_text(format!("{LEAF_PEM}{fake_ca}").as_bytes());
    assert!(prop(&out, "Certificat 1", "Signature vérifiée").starts_with("NON"), "{}", prop(&out, "Certificat 1", "Signature vérifiée"));
    assert_ne!(ca_der, der_of_pem(&fake_ca));
}

#[test]
fn a_certificate_alone_cannot_have_its_issuer_checked() {
    let out = read_text(LEAF_PEM.as_bytes());
    assert_eq!(prop(&out, "Certificat 1", "Signature vérifiée"), "non vérifiable : le certificat de l'émetteur ne suit pas dans le fichier");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lecture : formats

#[test]
fn a_der_certificate_is_read() {
    let out = read_text(&der_of_pem(LEAF_PEM));
    assert_eq!(value(&out, "Format"), "DER");
    assert_eq!(prop(&out, "Certificat 1", "Empreinte SHA-256"), LEAF_SHA256);
}

#[test]
fn a_der_request_is_read() {
    let made = make::csr(&params("a.exemple.fr", KeyKind::P256)).unwrap();
    let out = read_text(&made.public_der);
    assert_eq!(value(&out, "Format"), "DER");
    assert_eq!(value(&out, "Contenu"), "1 demande(s) de certificat");
    assert_eq!(prop(&out, "Demande (CSR) 1", "Sujet"), "CN=a.exemple.fr");
    assert_eq!(prop(&out, "Demande (CSR) 1", "Empreinte SHA-256"), sha256_hex(&made.public_der));
}

#[test]
fn a_pem_request_reports_names_key_and_signature() {
    let mut p = params("api.exemple.fr 192.0.2.7", KeyKind::P384);
    p.organization = "Exemple SARL".into();
    let made = make::csr(&p).unwrap();
    let out = read_text(made.public_pem.as_bytes());
    let b = "Demande (CSR) 1";
    assert_eq!(prop(&out, b, "Sujet"), "O=Exemple SARL, CN=api.exemple.fr");
    assert_eq!(prop(&out, b, "Clé publique"), "ECDSA P-384");
    assert_eq!(prop(&out, b, "Signature"), "ECDSA avec SHA-384");
    assert_eq!(prop(&out, b, "Noms demandés (SAN)"), "api.exemple.fr, 192.0.2.7");
    assert!(prop(&out, b, "Signature vérifiée").starts_with("oui"));
    assert_eq!(value(&out, "Remarques"), "0");
}

#[test]
fn a_request_with_a_broken_signature_is_flagged() {
    let made = make::csr(&params("a.exemple.fr", KeyKind::P256)).unwrap();
    let mut der = made.public_der.clone();
    let last = der.len() - 1;
    der[last] ^= 0x01;
    let out = read_text(&der);
    assert!(prop(&out, "Demande (CSR) 1", "Signature vérifiée").starts_with("NON"));
    assert!(out.text.contains("la signature de la demande est invalide"), "{}", out.text);
}

#[test]
fn a_request_without_names_is_flagged() {
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, "sans-nom.exemple.fr");
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let request = p.serialize_request(&key).unwrap();
    let out = read_text(request.der());
    assert!(out.text.contains("aucun nom alternatif (SAN)"), "{}", out.text);
    assert!(!has_prop(&out, "Demande (CSR) 1", "Noms demandés (SAN)"));
}

#[test]
fn windows_line_endings_and_text_around_the_blocks_are_accepted() {
    let crlf = LEAF_PEM.replace('\n', "\r\n");
    assert_eq!(value(&read_text(crlf.as_bytes()), "Contenu"), "1 certificat(s)");
    let with_text = format!("Certificate:\n    Data:\n        Version: 3\n\n{LEAF_PEM}\nfin du fichier\n");
    assert_eq!(value(&read_text(with_text.as_bytes()), "Contenu"), "1 certificat(s)");
}

#[test]
fn certificate_labels_of_other_tools_are_understood() {
    let der = der_of_pem(LEAF_PEM);
    for label in ["X509 CERTIFICATE", "TRUSTED CERTIFICATE"] {
        assert_eq!(value(&read_text(pem_block(label, &der).as_bytes()), "Contenu"), "1 certificat(s)", "{label}");
    }
    let csr = make::csr(&params("a.exemple.fr", KeyKind::P256)).unwrap();
    assert_eq!(value(&read_text(pem_block("NEW CERTIFICATE REQUEST", &csr.public_der).as_bytes()), "Contenu"), "1 demande(s) de certificat");
}

#[test]
fn other_blocks_are_named_but_not_interpreted() {
    let text = format!("{}{}{}", pem_block("PUBLIC KEY", b"abc"), pem_block("DH PARAMETERS", b"def"), pem_block("CERTIFICATE", b"pas un certificat"));
    let out = read_text(text.as_bytes());
    assert_eq!(value(&out, "Contenu"), "1 certificat(s), 1 clé(s) publique(s), 1 autre(s) bloc(s)");
    assert_eq!(prop(&out, "Clé publique 1", "Contenu"), "clé publique seule (pas un certificat)");
    assert_eq!(prop(&out, "Autre bloc 1", "Contenu"), "bloc « DH PARAMETERS » non pris en charge");
    assert!(prop(&out, "Certificat 1", "Erreur").starts_with("certificat illisible"), "{}", prop(&out, "Certificat 1", "Erreur"));
    assert!(out.text.contains("Certificat 1 : certificat illisible"), "{}", out.text);
}

#[test]
fn a_file_with_many_blocks_is_cut_at_two_hundred() {
    let der = der_of_pem(LEAF_PEM);
    let block = pem_block("CERTIFICATE", &der);
    let loaded = read::parse_bytes(block.repeat(205).as_bytes()).unwrap();
    assert_eq!(loaded.blocks.len(), 200);
    assert_eq!(loaded.unread, 5);
    let out = view::render_read(&loaded, "gros", NOW);
    assert!(out.text.contains("5 bloc(s) de plus n'ont pas été lus"), "{}", out.text);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lecture : clés privées jamais lues ni affichées

/// Bloc de clé privée avec son étiquette, et une ligne de son contenu à chercher dans les résultats.
fn private_key_block(label: &str) -> (String, String) {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let block = pem_block(label, &key.serialize_der());
    let secret_line = block.lines().nth(1).unwrap().to_string();
    (block, secret_line)
}

#[test]
fn private_keys_are_reported_and_never_shown() {
    for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"] {
        let (block, secret_line) = private_key_block(label);
        assert!(secret_line.len() > 20);
        let out = read_text(format!("{LEAF_PEM}{block}").as_bytes());
        assert_eq!(value(&out, "Contenu"), "1 certificat(s), 1 clé(s) privée(s)", "{label}");
        assert_eq!(prop(&out, "Clé privée 1", "Contenu"), format!("clé privée (« {label} ») : ni lue ni affichée"));
        assert!(out.text.contains("ce fichier contient une clé privée"), "{}", out.text);
        let everything = serde_json::to_string(&out).unwrap();
        assert!(!everything.contains(&secret_line), "{label} : le contenu de la clé ne doit apparaître nulle part");
    }
}

#[test]
fn a_file_holding_only_a_private_key_is_reported_without_a_certificate() {
    let (block, secret) = private_key_block("PRIVATE KEY");
    let out = read_text(block.as_bytes());
    assert_eq!(value(&out, "Contenu"), "1 clé(s) privée(s)");
    assert!(!has_label(&out, "Expiration du premier certificat"));
    assert!(!serde_json::to_string(&out).unwrap().contains(&secret));
}

#[test]
fn the_private_key_is_not_even_kept_in_the_loaded_blocks() {
    let (block, _) = private_key_block("PRIVATE KEY");
    let loaded = read::parse_bytes(block.as_bytes()).unwrap();
    assert!(matches!(&loaded.blocks[0], Block::PrivateKey(label) if label == "PRIVATE KEY"));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lecture : erreurs

#[test]
fn unreadable_content_gets_a_clear_message() {
    assert!(read::parse_bytes(b"").unwrap_err().contains("vide"));
    let junk: Vec<u8> = (0..300u32).map(|i| (i * 7 % 251) as u8).collect();
    let error = read::parse_bytes(&junk).unwrap_err();
    assert!(error.contains("non reconnu") && error.contains(".pfx"), "{error}");
    let error = read::parse_bytes(b"-----BEGIN CERTIFICATE-----\nAAAA\n").unwrap_err();
    assert!(error.contains("Aucun bloc PEM lisible"), "{error}");
    assert!(read::parse_bytes(b"texte quelconque, sans rien de PEM").is_err());
}

#[test]
fn a_der_file_with_trailing_garbage_is_still_a_certificate_or_a_clean_error() {
    let mut der = der_of_pem(LEAF_PEM);
    der.truncate(der.len() - 20);
    assert!(read::parse_bytes(&der).is_err(), "certificat tronqué : message d'erreur, pas de plantage");
}

#[test]
fn load_reports_missing_files_folders_and_big_files() {
    let dir = Dir::new("load");
    let error = read::load(&dir.path().join("absent.pem")).unwrap_err();
    assert!(error.contains("Impossible de lire"), "{error}");
    let error = read::load(dir.path()).unwrap_err();
    assert!(error.contains("n'est pas un fichier"), "{error}");
    let big = dir.path().join("gros.pem");
    fs::write(&big, vec![b'a'; 5 * 1024 * 1024 + 1]).unwrap();
    assert!(read::load(&big).unwrap_err().contains("trop gros"));
    let ok = dir.path().join("ok.pem");
    fs::write(&ok, LEAF_PEM).unwrap();
    let loaded: Loaded = read::load(&ok).unwrap();
    assert!(loaded.pem && loaded.blocks.len() == 1);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Utilitaire : champs, modes et erreurs

fn run(fields: serde_json::Value) -> Result<Output, multitool_core::UtilityError> {
    let mut input = Input::new();
    for (k, v) in fields.as_object().unwrap() {
        input = input.with(k, v.clone());
    }
    CertTools.run(&input)
}

fn error_of(fields: serde_json::Value) -> String {
    run(fields).expect_err("une erreur était attendue").to_string()
}

#[test]
fn the_utility_is_described() {
    let info = CertTools.info();
    assert_eq!(info.id, "cert_tools");
    assert_eq!(info.category, "Texte");
    assert_eq!(info.order, 70);
    let ids: Vec<String> = CertTools.fields().iter().map(|f| f.id.clone()).collect();
    assert_eq!(ids, ["mode", "file", "names", "organization", "country", "days", "key_type", "folder", "file_name"]);
    for reserved in ["format", "quiet", "lang"] {
        assert!(!ids.iter().any(|i| i == reserved), "{reserved} est réservé à la ligne de commande");
    }
}

#[test]
fn reading_is_the_default_mode() {
    let dir = Dir::new("default-mode");
    let path = dir.path().join("a.pem");
    fs::write(&path, LEAF_PEM).unwrap();
    let by_default = run(json!({ "file": path.to_string_lossy() })).unwrap();
    let explicit = run(json!({ "mode": "read", "file": path.to_string_lossy() })).unwrap();
    assert_eq!(by_default.grid, explicit.grid);
    assert_eq!(value(&by_default, "Fichier"), "a.pem");
}

#[test]
fn the_file_path_may_be_quoted() {
    let dir = Dir::new("quoted");
    let path = dir.path().join("a.pem");
    fs::write(&path, LEAF_PEM).unwrap();
    assert!(run(json!({ "file": format!("\"{}\"", path.display()) })).is_ok(), "chemin copié avec ses guillemets depuis l'Explorateur");
}

#[test]
fn reading_needs_a_file_and_unknown_modes_are_refused() {
    assert!(error_of(json!({ "mode": "read" })).contains("Choisissez le fichier à lire"));
    assert!(error_of(json!({ "mode": "read", "file": "   " })).contains("Choisissez le fichier à lire"));
    assert!(error_of(json!({ "mode": "bizarre" })).contains("Mode inconnu"));
}

#[test]
fn creating_checks_everything_before_writing_anything() {
    let dir = Dir::new("validate");
    let folder = dir.path().to_string_lossy().to_string();
    for (fields, expected) in [
        (json!({ "mode": "selfsigned", "folder": folder }), "Écrivez au moins un nom"),
        (json!({ "mode": "selfsigned", "names": "a.exemple.fr" }), "Choisissez le dossier"),
        (json!({ "mode": "selfsigned", "names": "a.exemple.fr", "folder": folder, "days": 0 }), "entre 1 et 3650"),
        (json!({ "mode": "selfsigned", "names": "a.exemple.fr", "folder": folder, "days": 3651 }), "entre 1 et 3650"),
        (json!({ "mode": "selfsigned", "names": "a b!.fr", "folder": folder }), "refusé"),
        (json!({ "mode": "csr", "names": "a.exemple.fr", "folder": folder, "key_type": "rsa" }), "Type de clé inconnu"),
        (json!({ "mode": "csr", "names": "a.exemple.fr", "folder": folder, "country": "FRA" }), "deux lettres"),
        (json!({ "mode": "csr", "names": "a.exemple.fr", "folder": folder, "organization": "x".repeat(70) }), "64 caractères"),
        (json!({ "mode": "csr", "names": "a.exemple.fr", "folder": dir.path().join("absent").to_string_lossy() }), "n'existe pas"),
    ] {
        let error = error_of(fields.clone());
        assert!(error.contains(expected), "{fields} : {error}");
    }
    assert!(dir.files().is_empty(), "rien ne doit être écrit quand un réglage est refusé : {:?}", dir.files());
}

#[test]
fn the_validity_is_ignored_for_a_request() {
    let dir = Dir::new("csr-days");
    let out = run(json!({ "mode": "csr", "names": "a.exemple.fr", "folder": dir.path().to_string_lossy(), "days": 99999 })).unwrap();
    assert_eq!(value(&out, "Opération"), "Demande de certificat (CSR) créée");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Utilitaire : création de bout en bout

#[test]
fn a_self_signed_certificate_is_created_checked_and_written() {
    let dir = Dir::new("e2e-self");
    let out = run(json!({
        "mode": "selfsigned", "names": "serveur.exemple.fr\n*.exemple.fr, 192.0.2.10", "organization": "Exemple SARL", "country": "FR",
        "days": 90, "key_type": "p256", "folder": dir.path().to_string_lossy()
    }))
    .unwrap();
    assert_eq!(dir.files(), ["serveur.exemple.fr.crt", "serveur.exemple.fr.key"]);
    assert_eq!(value(&out, "Opération"), "Certificat auto-signé créé");
    assert_eq!(value(&out, "Fichier du certificat"), dir.path().join("serveur.exemple.fr.crt").display().to_string());
    assert_eq!(value(&out, "Fichier de la clé privée"), dir.path().join("serveur.exemple.fr.key").display().to_string());
    assert_eq!(value(&out, "Sujet"), "C=FR, O=Exemple SARL, CN=serveur.exemple.fr");
    assert_eq!(value(&out, "Noms alternatifs (SAN)"), "serveur.exemple.fr, *.exemple.fr, 192.0.2.10");
    assert_eq!(value(&out, "Durée de validité"), "90 jours");
    assert_eq!(value(&out, "Signature vérifiée"), "oui, par sa propre clé");
    assert_eq!(value(&out, "Clé publique"), "ECDSA P-256");
    // Le fichier écrit est bien celui qui est décrit, et il se relit tel quel.
    let written = fs::read_to_string(dir.path().join("serveur.exemple.fr.crt")).unwrap();
    assert_eq!(out.copy.as_deref(), Some(written.as_str()));
    assert_eq!(value(&out, "Empreinte SHA-256"), sha256_hex(&der_of_pem(&written)));
    let reread = run(json!({ "file": dir.path().join("serveur.exemple.fr.crt").to_string_lossy() })).unwrap();
    assert_eq!(prop(&reread, "Certificat 1", "Empreinte SHA-256"), value(&out, "Empreinte SHA-256"));
    assert_eq!(prop(&reread, "Certificat 1", "Numéro de série"), value(&out, "Numéro de série"));
    assert!(out.text.contains("pas affichée ici") && out.text.contains("auto-signé"), "{}", out.text);
}

#[test]
fn a_result_whose_signature_does_not_check_is_never_written() {
    let dir = Dir::new("verify-made");
    for self_signed in [true, false] {
        let params = params("a.exemple.fr", KeyKind::P256);
        let mut made = if self_signed { make::self_signed(&params, NOW) } else { make::csr(&params) }.unwrap();
        assert!(verify_made(&made, self_signed, NOW).is_ok());
        *made.public_der.last_mut().unwrap() ^= 1;
        let error = verify_made(&made, self_signed, NOW).unwrap_err().to_string();
        assert!(error.contains("ne passe pas la vérification"), "{error}");
    }
    assert!(dir.files().is_empty());
}

#[test]
fn the_validity_defaults_to_one_year() {
    let dir = Dir::new("default-days");
    let out = run(json!({ "mode": "selfsigned", "names": "a.exemple.fr", "folder": dir.path().to_string_lossy() })).unwrap();
    assert_eq!(value(&out, "Durée de validité"), "365 jours");
}

#[test]
fn the_private_key_is_written_to_its_file_and_nowhere_else() {
    let dir = Dir::new("e2e-secret");
    for mode in ["selfsigned", "csr"] {
        let out = run(json!({ "mode": mode, "names": format!("{mode}.exemple.fr"), "folder": dir.path().to_string_lossy() })).unwrap();
        let key_text = fs::read_to_string(dir.path().join(format!("{mode}.exemple.fr.key"))).unwrap();
        let secret = key_text.lines().nth(1).unwrap();
        assert!(secret.len() > 20);
        let everything = serde_json::to_string(&out).unwrap();
        assert!(!everything.contains(secret), "{mode} : la clé privée ne doit pas figurer dans le résultat (donc pas dans l'historique)");
        assert!(!everything.contains("PRIVATE KEY"), "{mode}");
        assert!(out.copy.as_deref().is_some_and(|c| !c.contains("PRIVATE")), "{mode} : le bouton Copier ne place que la partie publique");
    }
}

#[test]
fn a_request_is_created_checked_and_written() {
    let dir = Dir::new("e2e-csr");
    let out = run(json!({ "mode": "csr", "names": "api.exemple.fr mail.exemple.fr", "organization": "Exemple SARL", "key_type": "p384", "folder": dir.path().to_string_lossy() })).unwrap();
    assert_eq!(dir.files(), ["api.exemple.fr.csr", "api.exemple.fr.key"]);
    assert_eq!(value(&out, "Opération"), "Demande de certificat (CSR) créée");
    assert_eq!(value(&out, "Fichier de la demande"), dir.path().join("api.exemple.fr.csr").display().to_string());
    assert_eq!(value(&out, "Noms demandés (SAN)"), "api.exemple.fr, mail.exemple.fr");
    assert!(value(&out, "Signature vérifiée").starts_with("oui"));
    assert!(out.text.contains("autorité de certification"), "{}", out.text);
    assert!(!out.text.contains("auto-signé"));
    let written = fs::read_to_string(dir.path().join("api.exemple.fr.csr")).unwrap();
    assert_eq!(value(&out, "Empreinte SHA-256"), sha256_hex(&der_of_pem(&written)));
}

#[test]
fn creating_twice_never_overwrites() {
    let dir = Dir::new("e2e-twice");
    let fields = json!({ "mode": "selfsigned", "names": "a.exemple.fr", "folder": dir.path().to_string_lossy() });
    run(fields.clone()).unwrap();
    let first = fs::read(dir.path().join("a.exemple.fr.crt")).unwrap();
    let first_key = fs::read(dir.path().join("a.exemple.fr.key")).unwrap();
    let second = run(fields).unwrap();
    assert_eq!(dir.files(), ["a.exemple.fr (2).crt", "a.exemple.fr (2).key", "a.exemple.fr.crt", "a.exemple.fr.key"]);
    assert_eq!(fs::read(dir.path().join("a.exemple.fr.crt")).unwrap(), first);
    assert_eq!(fs::read(dir.path().join("a.exemple.fr.key")).unwrap(), first_key);
    assert!(value(&second, "Fichier du certificat").ends_with("a.exemple.fr (2).crt"));
}

#[test]
fn the_file_name_is_chosen_and_made_safe() {
    let dir = Dir::new("e2e-name");
    let folder = dir.path().to_string_lossy().to_string();
    run(json!({ "mode": "csr", "names": "a.exemple.fr", "folder": folder, "file_name": "mon-site" })).unwrap();
    run(json!({ "mode": "csr", "names": "a.exemple.fr", "folder": folder, "file_name": "../../evil" })).unwrap();
    run(json!({ "mode": "csr", "names": "*.exemple.fr", "folder": folder })).unwrap();
    run(json!({ "mode": "csr", "names": "2001:db8::1", "folder": folder })).unwrap();
    run(json!({ "mode": "csr", "names": "a.exemple.fr", "folder": folder, "file_name": "con" })).unwrap();
    assert_eq!(dir.files(), ["2001_db8__1.csr", "2001_db8__1.key", "_con.csr", "_con.key", "evil.csr", "evil.key", "mon-site.csr", "mon-site.key", "wildcard.exemple.fr.csr", "wildcard.exemple.fr.key"]);
}

#[test]
fn international_names_are_reported_as_converted() {
    let dir = Dir::new("e2e-idn");
    let out = run(json!({ "mode": "selfsigned", "names": "bücher.example", "folder": dir.path().to_string_lossy() })).unwrap();
    assert!(out.text.contains("nom internationalisé converti : bücher.example → xn--bcher-kva.example"), "{}", out.text);
    assert_eq!(dir.files(), ["xn--bcher-kva.example.crt", "xn--bcher-kva.example.key"]);
}

#[test]
fn the_result_is_available_in_english() {
    let dir = Dir::new("e2e-en");
    with_lang(Lang::En, || {
        let out = run(json!({ "mode": "selfsigned", "names": "a.exemple.fr", "folder": dir.path().to_string_lossy() })).unwrap();
        assert_eq!(value(&out, "Operation"), "Self-signed certificate created");
        assert_eq!(value(&out, "Signature checked"), "yes, with its own key");
        assert!(out.text.contains("The private key is in its file"), "{}", out.text);
        let reread = run(json!({ "file": dir.path().join("a.exemple.fr.crt").to_string_lossy() })).unwrap();
        assert_eq!(value(&reread, "Content"), "1 certificate(s)");
        assert!(reread.grid.as_ref().unwrap().columns == ["Block", "Property", "Value"]);
        assert!(error_of(json!({ "mode": "read" })).contains("Choose the file to read"));
        assert!(error_of(json!({ "mode": "selfsigned" })).contains("Write at least one name"));
    });
}

#[test]
fn the_french_output_has_no_english_leftovers() {
    let dir = Dir::new("e2e-fr");
    let out = run(json!({ "mode": "selfsigned", "names": "a.exemple.fr", "folder": dir.path().to_string_lossy() })).unwrap();
    let labels: Vec<&str> = out.table.iter().map(|e| e.label.as_str()).collect();
    assert!(labels.contains(&"Opération") && labels.contains(&"Sujet") && !labels.contains(&"Subject"), "{labels:?}");
}

#[test]
fn a_certificate_made_here_is_accepted_by_the_tls_stack_used_elsewhere_in_the_app() {
    // rustls (celui des autres outils) accepte ce certificat comme certificat de serveur pour ses noms, une fois la clé reconnue comme racine.
    use rustls::client::danger::ServerCertVerifier;
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use std::sync::Arc;
    let now_real = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    for kind in [KeyKind::P256, KeyKind::P384, KeyKind::Ed25519] {
        let made = make::self_signed(&params("serveur.exemple.fr 192.0.2.10", kind), now_real).unwrap();
        let der = CertificateDer::from(made.public_der.clone());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(der.clone()).unwrap();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(rustls::crypto::ring::default_provider())).build().unwrap();
        let check = |name: &str| verifier.verify_server_cert(&der, &[], &ServerName::try_from(name.to_string()).unwrap(), &[], UnixTime::now());
        check("serveur.exemple.fr").unwrap_or_else(|e| panic!("{kind:?} : {e:?}"));
        check("192.0.2.10").unwrap_or_else(|e| panic!("{kind:?} adresse IP : {e:?}"));
        assert!(check("autre.exemple.fr").is_err(), "{kind:?} : un autre nom est refusé");
    }
}
