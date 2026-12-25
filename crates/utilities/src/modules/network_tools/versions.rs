//! Versions de services lues dans les bannières (SSH, serveurs web, FTP) : produit et version, puis un avertissement
//! quand la version est connue pour une faille grave ou n'est plus maintenue.
//!
//! La liste est volontairement courte et prudente : elle ne retient que des cas documentés et largement connus.
//! Une bannière ne dit rien des correctifs que votre distribution a pu rapporter sur une ancienne version : un
//! avertissement veut dire « à vérifier », jamais « vulnérable à coup sûr ».

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Logiciel et version reconnus dans une bannière.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Product {
    /// Nom usuel (« OpenSSH », « Apache httpd », « nginx »…).
    pub name: String,
    /// Version telle qu'annoncée (« 8.9p1 », « 2.4.52 »).
    pub version: String,
    /// Reste de la bannière (système, protocole…), éventuellement vide.
    pub extra: String,
}

/// Avertissement sur une version : niveau (mêmes mots que la colonne « Risque ») et explication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub level: &'static str,
    pub text: String,
}

/// Reconnaît le logiciel et sa version dans une bannière brute (`SSH-2.0-OpenSSH_8.9p1 Ubuntu-3`, `Server: nginx/1.18.0`…).
pub fn parse_banner(banner: &str) -> Option<Product> {
    let banner = banner.trim();
    if let Some(rest) = banner.strip_prefix("SSH-") {
        let (protocol, software) = rest.split_once('-')?;
        let mut words = software.split_whitespace();
        let first = words.next()?;
        let (name, version) = first.split_once('_')?;
        let name = match name {
            "OpenSSH" => "OpenSSH",
            "dropbear" => "Dropbear",
            other => other,
        };
        let extra: Vec<&str> = words.collect();
        let mut extra_text = extra.join(" ");
        if !extra_text.is_empty() {
            extra_text.push_str("; ");
        }
        extra_text.push_str(&tf!("protocole {protocol}", "protocol {protocol}"));
        return Some(Product { name: name.to_string(), version: version.to_string(), extra: extra_text });
    }
    if let Some(server) = banner.strip_prefix("Server: ") {
        let mut words = server.split_whitespace();
        let first = words.next()?;
        let (name, version) = first.split_once('/')?;
        let extra = words.collect::<Vec<_>>().join(" ");
        let name = match name.to_ascii_lowercase().as_str() {
            "apache" => "Apache httpd".to_string(),
            "nginx" => "nginx".to_string(),
            "microsoft-iis" => "Microsoft IIS".to_string(),
            _ => name.to_string(),
        };
        return Some(Product { name, version: version.to_string(), extra: extra.trim_matches(['(', ')']).to_string() });
    }
    if banner.starts_with("220") {
        let text = banner.trim_start_matches("220").trim_start_matches([' ', '-']);
        for (needle, name) in [("vsftpd", "vsftpd"), ("proftpd", "ProFTPD"), ("pure-ftpd", "Pure-FTPd")] {
            let lower = text.to_lowercase();
            if let Some(at) = lower.find(needle) {
                let after = &text[at + needle.len()..];
                let version: String = after.trim_start().trim_start_matches(['(', '/']).chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                if !version.is_empty() {
                    return Some(Product { name: name.to_string(), version, extra: String::new() });
                }
            }
        }
    }
    None
}

/// Composantes numériques d'une version (« 8.9p1 » → [8, 9, 1], « 2.4.52 » → [2, 4, 52]).
fn numbers(version: &str) -> Vec<u64> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter(|part| !part.is_empty())
        .filter_map(|part| part.parse().ok())
        .collect()
}

/// Compare deux versions composante par composante (une composante absente vaut 0).
fn compare(a: &str, b: &str) -> std::cmp::Ordering {
    let (a, b) = (numbers(a), numbers(b));
    for i in 0..a.len().max(b.len()) {
        let ordering = a.get(i).copied().unwrap_or(0).cmp(&b.get(i).copied().unwrap_or(0));
        if ordering != std::cmp::Ordering::Equal {
            return ordering;
        }
    }
    std::cmp::Ordering::Equal
}

fn alert(level: &'static str, text: &str) -> Option<Alert> {
    Some(Alert { level, text: text.to_string() })
}

/// Avertissement pour une version connue pour une faille grave ou qui n'est plus maintenue ; `None` sinon.
pub fn check(product: &Product) -> Option<Alert> {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let v = product.version.as_str();
    let before = |limit: &str| compare(v, limit) == Less;
    let from_to = |low: &str, high: &str| compare(v, low) != Less && compare(v, high) == Less;
    match product.name.as_str() {
        "OpenSSH" => {
            if from_to("8.5", "9.8") {
                alert("Moyen", tr("OpenSSH 8.5 à 9.7 : faille « regreSSHion » (CVE-2024-6387), corrigée dans la 9.8. Vérifiez que votre distribution a bien installé le correctif.", "OpenSSH 8.5 to 9.7: “regreSSHion” flaw (CVE-2024-6387), fixed in 9.8. Check that your distribution has actually installed the fix."))
            } else if before("7.4") {
                alert("Moyen", tr("OpenSSH avant 7.4 : version très ancienne, plus maintenue ; mettez à jour.", "OpenSSH before 7.4: very old version, no longer maintained; update."))
            } else {
                None
            }
        }
        "Apache httpd" => {
            if compare(v, "2.4.49") == Equal || compare(v, "2.4.50") == Equal {
                alert("Élevé", tr("Apache 2.4.49 et 2.4.50 : failles de traversée de chemin exploitées activement (CVE-2021-41773, CVE-2021-42013). Passez à la 2.4.51 ou plus récente.", "Apache 2.4.49 and 2.4.50: path traversal flaws that are actively exploited (CVE-2021-41773, CVE-2021-42013). Move to 2.4.51 or newer."))
            } else if before("2.4") {
                alert("Moyen", tr("Apache 2.2 et antérieur : fin de vie depuis décembre 2017, plus aucun correctif de sécurité.", "Apache 2.2 and earlier: end of life since December 2017, no more security fixes."))
            } else {
                None
            }
        }
        "nginx" => before("1.20.1").then(|| Alert { level: "Moyen", text: tr("nginx avant 1.20.1 : faille CVE-2021-23017 dans le résolveur DNS ; version plus maintenue, mettez à jour.", "nginx before 1.20.1: flaw CVE-2021-23017 in the DNS resolver; version no longer maintained, update.").into() }),
        "Microsoft IIS" => before("10.0").then(|| Alert { level: "Moyen", text: tr("IIS avant 10.0 : fonctionne sur une version de Windows qui n'est plus prise en charge, sans correctifs de sécurité.", "IIS before 10.0: runs on a Windows version that is no longer supported, with no security fixes.").into() }),
        "vsftpd" => (compare(v, "2.3.4") == Equal).then(|| Alert { level: "Élevé", text: tr("vsftpd 2.3.4 : version piégée par une porte dérobée (CVE-2011-2523). Réinstallez une version saine.", "vsftpd 2.3.4: version booby-trapped with a backdoor (CVE-2011-2523). Reinstall a clean version.").into() }),
        "ProFTPD" => (compare(v, "1.3.5") != Greater).then(|| Alert { level: "Moyen", text: tr("ProFTPD 1.3.5 et antérieur : faille du module mod_copy (CVE-2015-3306) si ce module est activé ; mettez à jour.", "ProFTPD 1.3.5 and earlier: flaw in the mod_copy module (CVE-2015-3306) if this module is enabled; update.").into() }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn product(name: &str, version: &str) -> Product {
        Product { name: name.into(), version: version.into(), extra: String::new() }
    }

    #[test]
    fn ssh_banners_give_product_and_version() {
        let p = parse_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").unwrap();
        assert_eq!((p.name.as_str(), p.version.as_str()), ("OpenSSH", "8.9p1"));
        assert!(p.extra.contains("Ubuntu-3ubuntu0.1") && p.extra.contains("protocole 2.0"));
        let d = parse_banner("SSH-2.0-dropbear_2022.83").unwrap();
        assert_eq!((d.name.as_str(), d.version.as_str()), ("Dropbear", "2022.83"));
    }

    #[test]
    fn web_server_headers_give_product_and_version() {
        let a = parse_banner("Server: Apache/2.4.52 (Ubuntu)").unwrap();
        assert_eq!((a.name.as_str(), a.version.as_str(), a.extra.as_str()), ("Apache httpd", "2.4.52", "Ubuntu"));
        assert_eq!(parse_banner("Server: nginx/1.18.0").unwrap(), Product { name: "nginx".into(), version: "1.18.0".into(), extra: String::new() });
        assert_eq!(parse_banner("Server: Microsoft-IIS/10.0").unwrap().name, "Microsoft IIS");
        assert!(parse_banner("Server: cloudflare").is_none(), "sans version, rien à comparer");
    }

    #[test]
    fn ftp_greetings_give_product_and_version() {
        let v = parse_banner("220 (vsFTPd 3.0.5)").unwrap();
        assert_eq!((v.name.as_str(), v.version.as_str()), ("vsftpd", "3.0.5"));
        let p = parse_banner("220 ProFTPD 1.3.5 Server (Debian) [::ffff:10.0.0.1]").unwrap();
        assert_eq!((p.name.as_str(), p.version.as_str()), ("ProFTPD", "1.3.5"));
        assert!(parse_banner("220 Bienvenue").is_none());
        assert!(parse_banner("").is_none());
    }

    #[test]
    fn versions_are_compared_by_number_not_by_text() {
        use std::cmp::Ordering::{Equal, Greater, Less};
        assert_eq!(compare("2.4.9", "2.4.10"), Less, "9 est avant 10, contrairement à l'ordre alphabétique");
        assert_eq!(compare("8.9p1", "8.9"), Greater);
        assert_eq!(compare("1.20", "1.20.0"), Equal);
        assert_eq!(compare("10.0", "9.8"), Greater);
    }

    #[test]
    fn known_bad_versions_are_flagged() {
        assert_eq!(check(&product("Apache httpd", "2.4.49")).unwrap().level, "Élevé");
        assert_eq!(check(&product("Apache httpd", "2.4.50")).unwrap().level, "Élevé");
        assert!(check(&product("Apache httpd", "2.4.51")).is_none());
        assert!(check(&product("Apache httpd", "2.2.34")).unwrap().text.contains("fin de vie"));
        assert!(check(&product("vsftpd", "2.3.4")).unwrap().text.contains("CVE-2011-2523"));
        assert!(check(&product("vsftpd", "3.0.5")).is_none());
        assert!(check(&product("ProFTPD", "1.3.5")).is_some());
        assert!(check(&product("ProFTPD", "1.3.6")).is_none());
        assert!(check(&product("nginx", "1.18.0")).is_some());
        assert!(check(&product("nginx", "1.20.1")).is_none());
        assert!(check(&product("Microsoft IIS", "7.5")).is_some());
        assert!(check(&product("Microsoft IIS", "10.0")).is_none());
    }

    #[test]
    fn openssh_ranges_are_respected() {
        assert!(check(&product("OpenSSH", "9.2p1")).unwrap().text.contains("CVE-2024-6387"));
        assert!(check(&product("OpenSSH", "8.5p1")).unwrap().text.contains("CVE-2024-6387"));
        assert!(check(&product("OpenSSH", "9.8p1")).is_none(), "corrigée");
        assert!(check(&product("OpenSSH", "8.4p1")).is_none(), "avant la régression");
        assert!(check(&product("OpenSSH", "7.2p2")).unwrap().text.contains("très ancienne"));
        assert!(check(&product("OpenSSH", "7.4p1")).is_none());
    }

    #[test]
    fn unknown_software_is_never_flagged() {
        assert!(check(&product("Dropbear", "2011.54")).is_none());
        assert!(check(&product("Inconnu", "0.1")).is_none());
    }
}
