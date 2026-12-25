//! MTU du chemin vers une machine : la plus grande taille de paquet qui traverse le réseau sans être fragmentée.
//! On envoie des « ping » avec l'interdiction de fragmenter (bit DF) et une taille de données croissante, puis on
//! cherche par dichotomie la dernière taille qui passe ; MTU = données + 28 octets d'en-têtes (IPv4 20 + ICMP 8).
//! Utilise la commande `ping` du système (Linux, macOS et Windows ont chacun leurs options).

use multitool_core::i18n::tr;
use multitool_core::hidden_command;

/// En-têtes ajoutés aux données d'un ping IPv4.
pub const HEADERS: usize = 28;
/// Plus grande taille de données essayée (MTU 1500 d'Ethernet).
pub const CEILING: usize = 1500 - HEADERS;
/// Taille de contrôle sans interdiction de fragmenter : la cible répond-elle au ping ?
const PROBE_SIZE: usize = 32;

/// Système dont on construit la commande `ping`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Apple,
    Windows,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::Apple
        } else {
            Os::Linux
        }
    }
}

/// Programme et arguments d'un ping unique de `size` octets de données, avec (`df`) ou sans l'interdiction de fragmenter, délai de 2 s.
pub fn command(os: Os, host: &str, size: usize, df: bool) -> (&'static str, Vec<String>) {
    let size = size.to_string();
    let args: Vec<&str> = match (os, df) {
        (Os::Linux, true) => vec!["-c", "1", "-W", "2", "-M", "do", "-s", &size, host],
        (Os::Linux, false) => vec!["-c", "1", "-W", "2", "-s", &size, host],
        (Os::Apple, true) => vec!["-c", "1", "-W", "2000", "-D", "-s", &size, host],
        (Os::Apple, false) => vec!["-c", "1", "-W", "2000", "-s", &size, host],
        (Os::Windows, true) => vec!["-n", "1", "-w", "2000", "-f", "-l", &size, host],
        (Os::Windows, false) => vec!["-n", "1", "-w", "2000", "-l", &size, host],
    };
    ("ping", args.into_iter().map(String::from).collect())
}

/// Résultat d'un essai.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// La réponse est revenue.
    Passed,
    /// Refusé parce que trop gros (message de fragmentation) ; la MTU annoncée par le routeur ou la carte, si le message la donne.
    TooBig(Option<usize>),
    /// Aucune réponse : cible muette, ou routeur qui jette les paquets trop gros sans le dire.
    Lost,
}

/// Lit la sortie de `ping` (anglais, français, toutes plates-formes).
pub fn read_output(text: &str) -> Outcome {
    let lower = text.to_lowercase();
    if lower.contains("ttl=") {
        return Outcome::Passed;
    }
    if ["fragment", "frag needed", "too long", "trop long", "trop grand", "mtu"].iter().any(|k| lower.contains(k)) {
        return Outcome::TooBig(mtu_hint(&lower));
    }
    Outcome::Lost
}

/// Nombre qui suit « mtu » (`mtu = 1400`, `mtu=1500`, `mtu: 1492`).
fn mtu_hint(lower: &str) -> Option<usize> {
    let at = lower.find("mtu")? + 3;
    let digits: String = lower[at..].chars().skip_while(|c| !c.is_ascii_digit()).take_while(char::is_ascii_digit).collect();
    digits.parse().ok().filter(|m| (68..=65535).contains(m))
}

/// Un vrai essai avec la commande `ping` de la machine ; `None` si la commande est introuvable.
fn run_ping(host: &str, size: usize, df: bool) -> Option<Outcome> {
    let (program, args) = command(Os::current(), host, size, df);
    let output = hidden_command(program).args(args).output().ok()?;
    let text = format!("{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    Some(read_output(&text))
}

/// Résultat de la recherche.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// MTU en octets ; `limited` est faux quand la taille maximale essayée est passée (pas de limite constatée).
    Mtu { bytes: usize, limited: bool },
    /// La cible ne répond pas au ping : rien à mesurer.
    Silent,
    /// Même les plus petits paquets sont refusés.
    TooSmall,
}

/// Cherche par dichotomie la plus grande taille de données qui passe. `probe(taille, df)` fait un essai ;
/// `None` d'une sonde = commande de ping introuvable.
pub fn search(mut probe: impl FnMut(usize, bool) -> Option<Outcome>) -> Result<Found, String> {
    let missing = || tr("La commande `ping` est introuvable sur cette machine.", "The `ping` command was not found on this machine.").to_string();
    if probe(PROBE_SIZE, false).ok_or_else(missing)? != Outcome::Passed {
        return Ok(Found::Silent);
    }
    let biggest = probe(CEILING, true).ok_or_else(missing)?;
    if biggest == Outcome::Passed {
        return Ok(Found::Mtu { bytes: CEILING + HEADERS, limited: false });
    }
    // `low` passe, `high` ne passe pas.
    if probe(PROBE_SIZE, true).ok_or_else(missing)? != Outcome::Passed {
        return Ok(Found::TooSmall);
    }
    let (mut low, mut high) = (PROBE_SIZE, CEILING);
    // Le message du routeur donne souvent la bonne valeur d'emblée.
    if let Outcome::TooBig(Some(hint)) = biggest {
        let guess = hint.saturating_sub(HEADERS);
        if guess > low && guess < high {
            if probe(guess, true).ok_or_else(missing)? == Outcome::Passed {
                low = guess;
                if probe(guess + 1, true).ok_or_else(missing)? != Outcome::Passed {
                    return Ok(Found::Mtu { bytes: low + HEADERS, limited: true });
                }
                low += 1;
            } else {
                high = guess;
            }
        }
    }
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if probe(mid, true).ok_or_else(missing)? == Outcome::Passed {
            low = mid;
        } else {
            high = mid;
        }
    }
    Ok(Found::Mtu { bytes: low + HEADERS, limited: true })
}

/// Mesure la MTU vers `host` avec la commande `ping` de la machine.
pub fn measure(host: &str) -> Result<Found, String> {
    search(|size, df| run_ping(host, size, df))
}

/// Ce que la valeur trouvée évoque, d'après les tailles courantes des liaisons.
pub fn explain(bytes: usize) -> &'static str {
    match bytes {
        1500.. => tr("taille standard d'Ethernet : rien à signaler", "standard Ethernet size: nothing to report"),
        1493..=1499 => tr("légèrement sous 1500 : une encapsulation légère sur le chemin", "slightly below 1500: a light encapsulation on the path"),
        1492 => tr("typique d'une connexion PPPoE (certains abonnements ADSL ou fibre)", "typical of a PPPoE connection (some ADSL or fiber plans)"),
        1481..=1491 => tr("sous 1500 : PPPoE avec option ou tunnel léger", "below 1500: PPPoE with an option or a light tunnel"),
        1480 => tr("typique d'un tunnel IPv6 sur IPv4 (6in4) ou d'un GRE", "typical of an IPv6-over-IPv4 tunnel (6in4) or a GRE"),
        1421..=1479 => tr("un tunnel ou un VPN (IPsec, L2TP, OpenVPN) réduit la taille des paquets", "a tunnel or a VPN (IPsec, L2TP, OpenVPN) reduces the packet size"),
        1420 => tr("typique de WireGuard", "typical of WireGuard"),
        1280..=1419 => tr("un VPN ou un tunnel empile plusieurs en-têtes, ou une liaison mobile (4G/5G) limite les paquets", "a VPN or a tunnel stacks several headers, or a mobile link (4G/5G) limits the packets"),
        _ => tr("inférieure au minimum de 1280 d'IPv6 : liaison très particulière (satellite, radio, tunnels imbriqués)", "below IPv6's minimum of 1280: a very unusual link (satellite, radio, nested tunnels)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Chemin dont la MTU est `mtu` : tout ce qui est plus gros est refusé (avec ou sans message, selon `hint`).
    fn path(mtu: usize, hint: bool, silent: bool) -> impl FnMut(usize, bool) -> Option<Outcome> {
        move |size, df| {
            if silent {
                return Some(Outcome::Lost);
            }
            Some(if !df || size + HEADERS <= mtu { Outcome::Passed } else if hint { Outcome::TooBig(Some(mtu)) } else { Outcome::Lost })
        }
    }

    #[test]
    fn commands_match_each_system() {
        let (program, args) = command(Os::Linux, "1.1.1.1", 1472, true);
        assert_eq!((program, args.join(" ").as_str()), ("ping", "-c 1 -W 2 -M do -s 1472 1.1.1.1"));
        assert_eq!(command(Os::Linux, "h", 32, false).1.join(" "), "-c 1 -W 2 -s 32 h");
        assert_eq!(command(Os::Apple, "h", 1000, true).1.join(" "), "-c 1 -W 2000 -D -s 1000 h");
        assert_eq!(command(Os::Windows, "h", 1000, true).1.join(" "), "-n 1 -w 2000 -f -l 1000 h");
        assert_eq!(command(Os::Windows, "h", 32, false).1.join(" "), "-n 1 -w 2000 -l 32 h");
    }

    #[test]
    fn ping_output_is_read_in_every_system_and_language() {
        assert_eq!(read_output("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.4 ms"), Outcome::Passed);
        assert_eq!(read_output("Réponse de 1.1.1.1 : octets=1472 temps=12 ms TTL=57"), Outcome::Passed);
        assert_eq!(read_output("ping: local error: message too long, mtu=1500\n"), Outcome::TooBig(Some(1500)));
        assert_eq!(read_output("From 10.0.0.1 icmp_seq=1 Frag needed and DF set (mtu = 1400)"), Outcome::TooBig(Some(1400)));
        assert_eq!(read_output("Packet needs to be fragmented but DF set."), Outcome::TooBig(None));
        assert_eq!(read_output("Paquet à fragmenter mais DF défini."), Outcome::TooBig(None));
        assert_eq!(read_output("ping: sendmsg: Message too long"), Outcome::TooBig(None));
        assert_eq!(read_output("Request timed out."), Outcome::Lost);
        assert_eq!(read_output("Délai d'attente de la demande dépassé."), Outcome::Lost);
        assert_eq!(read_output(""), Outcome::Lost);
        assert_eq!(read_output("mtu=99999999"), Outcome::TooBig(None), "valeur absurde ignorée");
    }

    #[test]
    fn the_search_finds_the_exact_mtu_whatever_it_is() {
        for mtu in [1500usize, 1492, 1480, 1420, 1400, 1280, 1000, 600, 100] {
            for hint in [true, false] {
                let found = search(path(mtu, hint, false)).unwrap();
                match found {
                    Found::Mtu { bytes, limited } => {
                        assert_eq!(bytes, mtu, "MTU {mtu} (indice : {hint})");
                        assert_eq!(limited, mtu < 1500);
                    }
                    other => panic!("MTU {mtu} : {other:?}"),
                }
            }
        }
    }

    #[test]
    fn the_hint_makes_the_search_short() {
        let calls = RefCell::new(0);
        let mut inner = path(1400, true, false);
        let found = search(|size, df| {
            *calls.borrow_mut() += 1;
            inner(size, df)
        })
        .unwrap();
        assert_eq!(found, Found::Mtu { bytes: 1400, limited: true });
        assert!(*calls.borrow() <= 6, "{} essais", calls.borrow());
        let blind = RefCell::new(0);
        let mut inner = path(1400, false, false);
        search(|size, df| {
            *blind.borrow_mut() += 1;
            inner(size, df)
        })
        .unwrap();
        assert!(*blind.borrow() <= 16, "{} essais sans indice", blind.borrow());
    }

    #[test]
    fn a_silent_target_and_a_missing_command_are_told_apart() {
        assert_eq!(search(path(1500, false, true)).unwrap(), Found::Silent);
        assert!(search(|_, _| None).unwrap_err().contains("`ping` est introuvable"));
        // Seuls les très petits paquets sont refusés : MTU minuscule, rien à dire de plus.
        assert_eq!(search(|size, df| Some(if !df || size == 0 { Outcome::Passed } else { Outcome::Lost })).unwrap(), Found::TooSmall);
    }

    #[test]
    fn explanations_cover_the_usual_values() {
        assert!(explain(1500).contains("Ethernet"));
        assert!(explain(1492).contains("PPPoE"));
        assert!(explain(1480).contains("6in4"));
        assert!(explain(1420).contains("WireGuard"));
        assert!(explain(1400).contains("VPN"));
        assert!(explain(1200).contains("1280"));
    }

    #[test]
    fn the_real_ping_command_agrees_with_loopback_when_it_exists() {
        // Sur la boucle locale (MTU 65536 sous Linux) tout passe. Les autres systèmes et les environnements sans `ping` ou sans droits
        // donnent d'autres issues valables : on vérifie seulement qu'aucune ne sort de la plage possible.
        match measure("127.0.0.1") {
            Ok(Found::Mtu { bytes, .. }) => assert!((100..=1500).contains(&bytes), "{bytes}"),
            Ok(Found::Silent | Found::TooSmall) | Err(_) => {}
        }
    }
}
