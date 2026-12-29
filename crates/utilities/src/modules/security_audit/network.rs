//! Réseau et exposition, communs à Windows et Linux : fichier hosts modifié, serveurs DNS inconnus,
//! programmes qui écoutent sur toutes les interfaces.

use super::host::{Host, Os};
use super::{Finding, Level};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Fragments de noms de domaine d'éditeurs de sécurité et de sites de mises à jour. Une entrée du fichier
/// hosts qui les vise (blocage ou redirection) est typique d'un logiciel malveillant qui veut se protéger.
const SECURITY_DOMAINS: &[&str] = &["microsoft", "windowsupdate", "windows.com", "avast", "avg.com", "kaspersky", "eset", "malwarebytes", "symantec", "norton", "mcafee", "bitdefender", "sophos", "trendmicro", "defender", "avira", "virustotal", "clamav", "ubuntu.com", "debian.org", "archlinux", "fedoraproject"];

/// Adresses de DNS publics bien connus.
const KNOWN_DNS: &[&str] = &["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15", "2606:4700:4700::1111", "2001:4860:4860::8888"];

/// Indique si `ip` est une adresse locale (privée, boucle locale, lien local, CGNAT `100.64/10`, ULA IPv6).
/// Heuristique textuelle : une chaîne qui n'est pas une adresse valide renvoie `false`.
pub fn is_private(ip: &str) -> bool {
    let ip = ip.trim();
    if ip.contains(':') {
        let l = ip.to_lowercase();
        return l == "::1" || l.starts_with("fe80") || l.starts_with("fc") || l.starts_with("fd");
    }
    let o: Vec<u32> = ip.split('.').filter_map(|p| p.parse().ok()).collect();
    if o.len() != 4 {
        return false;
    }
    o[0] == 10 || o[0] == 127 || (o[0] == 192 && o[1] == 168) || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 169 && o[1] == 254) || (o[0] == 100 && (64..=127).contains(&o[1]))
}

/// Évalue la liste des serveurs DNS : tout serveur ni privé (routeur) ni dans `KNOWN_DNS` est jugé
/// inhabituel (niveau moyen). Liste vide : résultat « inconnu » plutôt que « sain ».
pub fn dns_finding(servers: &[String]) -> Finding {
    let title = tr("Serveurs DNS", "DNS servers");
    if servers.is_empty() {
        return Finding::unknown(title, tr("Aucun serveur DNS lu.", "No DNS server read."));
    }
    let odd: Vec<&String> = servers.iter().filter(|s| !is_private(s) && !KNOWN_DNS.contains(&s.as_str())).collect();
    if odd.is_empty() {
        Finding::ok(title, &tf!("DNS habituels : {}.", "Usual DNS: {}.", servers.join(", ")))
    } else {
        Finding::new(
            Level::Medium,
            tr("Serveur DNS inhabituel", "Unusual DNS server"),
            &tf!("Adresse(s) DNS non reconnue(s) : {}. Un logiciel malveillant ou un routeur piraté peut changer le DNS pour rediriger vers de faux sites (banque, messagerie).", "Unrecognised DNS address(es): {}. Malware or a hacked router can change the DNS to redirect you to fake sites (bank, mail).", odd.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")),
            tr("Vérifiez qu'il s'agit bien de celui de votre fournisseur. Sinon, remettez le DNS en automatique (ou 1.1.1.1 / 9.9.9.9) dans les paramètres de la carte réseau, et contrôlez le routeur.", "Check that it really is your provider's. Otherwise set the DNS back to automatic (or 1.1.1.1 / 9.9.9.9) in the network adapter settings, and check the router."),
        )
    }
}

/// Analyse le contenu du fichier hosts (`None` si illisible). Gravité décroissante : sites de sécurité
/// détournés (haut), redirections vers une IP précise (moyen), sinon sain. Les domaines simplement
/// bloqués vers `0.0.0.0`/`127.0.0.1` (bloqueurs de pub) ne sont pas suspects.
pub fn hosts_finding(text: Option<String>) -> Finding {
    let title = tr("Fichier hosts", "Hosts file");
    let Some(text) = text else { return Finding::unknown(title, tr("Fichier hosts illisible.", "Hosts file unreadable.")) };
    let mut security = Vec::new();
    let mut redirects = Vec::new();
    let mut blocked = 0usize;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut parts = line.split_whitespace();
        let (Some(ip), names) = (parts.next(), parts.collect::<Vec<_>>()) else { continue };
        if names.is_empty() {
            continue;
        }
        let sinkhole = matches!(ip, "0.0.0.0" | "127.0.0.1" | "::1" | "::");
        for name in names {
            let lower = name.to_lowercase();
            if matches!(lower.as_str(), "localhost" | "localhost.localdomain" | "ip6-localhost" | "ip6-loopback" | "broadcasthost" | "local" | "ip6-localnet" | "ip6-mcastprefix" | "ip6-allnodes" | "ip6-allrouters" | "ip6-allhosts") {
                continue;
            }
            if SECURITY_DOMAINS.iter().any(|d| lower.contains(d)) {
                security.push(format!("{lower} → {ip}"));
            } else if sinkhole {
                blocked += 1;
            } else {
                redirects.push(format!("{lower} → {ip}"));
            }
        }
    }
    if !security.is_empty() {
        return Finding::new(
            Level::High,
            tr("Fichier hosts : sites de sécurité ou de mises à jour détournés", "Hosts file: security or update sites hijacked"),
            &tf!("Des entrées bloquent ou redirigent des sites d'antivirus ou de mises à jour : {}. Les logiciels malveillants s'en servent pour empêcher leur détection.", "Some entries block or redirect antivirus or update sites: {}. Malware uses this to prevent its own detection.", security.iter().take(4).cloned().collect::<Vec<_>>().join(tr(" ; ", "; "))),
            tr("Supprimez ces lignes (éditeur en administrateur : C:\\Windows\\System32\\drivers\\etc\\hosts ou /etc/hosts), puis lancez un scan antivirus complet.", "Delete these lines (editor as administrator: C:\\Windows\\System32\\drivers\\etc\\hosts or /etc/hosts), then run a full antivirus scan."),
        );
    }
    if !redirects.is_empty() {
        return Finding::new(
            Level::Medium,
            tr("Fichier hosts : sites redirigés", "Hosts file: redirected sites"),
            &tf!("{} site(s) pointent vers une adresse précise, par exemple : {}. C'est parfois voulu (serveur de test), mais c'est aussi la méthode des faux sites bancaires.", "{} site(s) point to a specific address, for example: {}. This is sometimes intended (test server), but it is also the method of fake bank sites.", redirects.len(), redirects.iter().take(3).cloned().collect::<Vec<_>>().join(tr(" ; ", "; "))),
            tr("Supprimez les lignes que vous ne reconnaissez pas.", "Delete the lines you do not recognise."),
        );
    }
    Finding::ok(title, &if blocked > 0 { tf!("Aucune redirection suspecte ({blocked} domaine(s) simplement bloqués, par exemple par un bloqueur de publicité).", "No suspicious redirection ({blocked} domain(s) simply blocked, for example by an ad blocker).") } else { tr("Aucune redirection.", "No redirection.").to_string() })
}

/// Programmes à l'écoute sur toutes les interfaces : liste `(port, programme)`.
pub fn listeners_finding(list: &[(u16, String)]) -> Option<Finding> {
    if list.is_empty() {
        return None;
    }
    let mut items: Vec<String> = list.iter().map(|(p, n)| format!("{n} (port {p})")).collect();
    items.sort();
    items.dedup();
    let unknown = list.iter().filter(|(_, n)| n.is_empty() || n == "?").count();
    Some(Finding::new(
        Level::Low,
        tr("Programmes joignables depuis le réseau", "Programs reachable from the network"),
        &tf!("{} programme(s) acceptent des connexions extérieures : {}{}.", "{} program(s) accept outside connections: {}{}.", items.len(), items.iter().take(8).cloned().collect::<Vec<_>>().join(", "), if unknown > 0 { tr(" ; le nom de certains n'a pas pu être lu sans droits administrateur", "; the name of some could not be read without administrator rights") } else { "" }),
        tr("Pour chaque programme que vous n'utilisez pas depuis un autre appareil, arrêtez-le ou limitez-le à 127.0.0.1 dans sa configuration, ou bloquez son port au pare-feu.", "For each program you do not use from another device, stop it or limit it to 127.0.0.1 in its configuration, or block its port on the firewall."),
    ))
}

/// `ss -H -tulpn` : `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))`.
pub fn parse_ss(text: &str) -> Vec<(u16, String)> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let local = f.iter().find(|x| x.contains(':') && !x.starts_with("users:") && !x.ends_with(":*"))?;
            let (addr, port) = local.rsplit_once(':')?;
            if !matches!(addr, "0.0.0.0" | "*" | "[::]" | "::") {
                return None;
            }
            let name = l.split("((\"").nth(1).and_then(|r| r.split('"').next()).unwrap_or("?").to_string();
            Some((port.parse().ok()?, name))
        })
        .collect()
}

/// Extrait les adresses des lignes `nameserver` d'un `/etc/resolv.conf`.
pub fn parse_resolv(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.trim().strip_prefix("nameserver ")).map(|s| s.trim().to_string()).collect()
}

/// Lance les contrôles réseau propres au système de `host` ; chaque système ne passe que les vérifications
/// qu'il sait faire (rien pour `Os::Other`).
pub fn checks(host: &dyn Host) -> Vec<Finding> {
    let mut out = Vec::new();
    match host.os() {
        Os::Windows => out.push(hosts_finding(host.read("C:\\Windows\\System32\\drivers\\etc\\hosts"))),
        Os::Linux => {
            out.push(hosts_finding(host.read("/etc/hosts")));
            out.push(dns_finding(&host.read("/etc/resolv.conf").map(|t| parse_resolv(&t)).unwrap_or_default()));
            match host.run("ss", &["-H", "-tulpn"]) {
                Some(t) => out.extend(listeners_finding(&parse_ss(&t))),
                None => out.push(Finding::unknown(tr("Programmes joignables depuis le réseau", "Programs reachable from the network"), tr("La commande ss n'a pas répondu.", "The ss command did not answer."))),
            }
            if host.read("/etc/environment").is_some_and(|t| t.to_lowercase().contains("proxy=")) {
                out.push(Finding::new(Level::Low, tr("Proxy système configuré", "System proxy configured"), tr("Un proxy est défini dans /etc/environment : tout le trafic web peut transiter par lui.", "A proxy is set in /etc/environment: all web traffic may go through it."), tr("Vérifiez que ce proxy est bien celui de votre organisation ; sinon supprimez la ligne.", "Check that this proxy is your organisation's; otherwise delete the line.")));
            }
        }
        Os::Other => {}
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::host::FakeHost;
    use super::*;

    #[test]
    fn private_and_public_dns() {
        assert!(is_private("192.168.1.254") && is_private("172.20.0.1") && is_private("127.0.0.53") && is_private("fe80::1"));
        assert!(!is_private("172.32.0.1") && !is_private("185.1.2.3"));
        assert_eq!(dns_finding(&["192.168.1.254".into(), "1.1.1.1".into()]).level, Level::Ok);
        let f = dns_finding(&["185.44.12.9".into()]);
        assert_eq!(f.level, Level::Medium);
        assert!(f.detail.contains("185.44.12.9") && !f.fix.is_empty());
        assert_eq!(dns_finding(&[]).level, Level::Unknown);
    }

    #[test]
    fn hosts_file_grades_the_redirections() {
        let normal = "127.0.0.1 localhost\n::1 localhost ip6-localhost\n# commentaire\n0.0.0.0 pub.example.com\n";
        let f = hosts_finding(Some(normal.into()));
        assert_eq!(f.level, Level::Ok);
        assert!(f.detail.contains("1 domaine"));
        let redirected = hosts_finding(Some("203.0.113.5 www.mabanque.fr\n".into()));
        assert_eq!(redirected.level, Level::Medium);
        let blocked_av = hosts_finding(Some("0.0.0.0 update.kaspersky.com\n127.0.0.1 windowsupdate.microsoft.com\n".into()));
        assert_eq!(blocked_av.level, Level::High);
        assert!(blocked_av.detail.contains("kaspersky"));
        assert_eq!(hosts_finding(None).level, Level::Unknown);
    }

    #[test]
    fn ss_output_lists_programs_on_all_interfaces_only() {
        let text = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=800,fd=3))\ntcp LISTEN 0 5 127.0.0.1:631 0.0.0.0:*\nudp UNCONN 0 0 *:5353 *:* users:((\"avahi-daemon\",pid=700,fd=12))\ntcp LISTEN 0 5 [::]:8080 [::]:*\n";
        let l = parse_ss(text);
        assert_eq!(l, vec![(22, "sshd".to_string()), (5353, "avahi-daemon".to_string()), (8080, "?".to_string())]);
        let f = listeners_finding(&l).unwrap();
        assert!(f.detail.contains("sshd (port 22)") && f.detail.contains("droits administrateur"));
        assert!(listeners_finding(&[]).is_none());
    }

    #[test]
    fn linux_checks_use_the_host() {
        let mut host = FakeHost::linux_good();
        host.files.insert("/etc/hosts".into(), "127.0.0.1 localhost\n".into());
        host.files.insert("/etc/resolv.conf".into(), "nameserver 127.0.0.53\n".into());
        host.commands.insert("ss".into(), "tcp LISTEN 0 1 0.0.0.0:9999 0.0.0.0:* users:((\"nc\",pid=1,fd=3))\n".into());
        let f = checks(&host);
        assert!(f.iter().any(|f| f.title == "Fichier hosts" && f.level == Level::Ok));
        assert!(f.iter().any(|f| f.title == "Programmes joignables depuis le réseau" && f.detail.contains("nc (port 9999)")));
    }
}
