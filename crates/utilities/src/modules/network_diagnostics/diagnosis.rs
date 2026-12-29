//! « Diagnostic réseau en un clic » : vérifie les maillons d'une connexion dans l'ordre (carte, passerelle,
//! serveurs DNS, internet par adresse IP, résolution et accès web, qualité) et conclut en une phrase par le
//! premier maillon défaillant. Lecture seule, aucun droit administrateur.

use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use super::connection_info::{default_gateway, dns_servers};
use super::dns_test::{self, Reply};
use super::latency::probe;

pub struct NetworkDiagnosis;

/// Sites de référence pour tester internet sans passer par le DNS.
const INTERNET_ADDRESSES: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];
const TCP_TIMEOUT: Duration = Duration::from_millis(1500);
const DNS_TIMEOUT: Duration = Duration::from_millis(2000);
const QUALITY_SAMPLES: usize = 8;
const LOSS_WARN_PERCENT: u64 = 10;
const SLOW_MS: f64 = 150.0;
const JITTER_WARN_MS: f64 = 60.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Bad,
    /// Non évalué : un maillon précédent est défaillant ou la mesure n'a pas pu être faite.
    Skipped,
}

impl Level {
    /// Libellé français du niveau (OK, À surveiller, PROBLÈME, Non testé).
    fn label(self) -> &'static str {
        match self {
            Level::Ok => "OK",
            Level::Warn => tr("À surveiller", "Needs attention"),
            Level::Bad => tr("PROBLÈME", "PROBLEM"),
            Level::Skipped => tr("Non testé", "Not tested"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Step {
    pub id: &'static str,
    pub title: &'static str,
    pub level: Level,
    pub detail: String,
    /// Précision pour la conclusion (ex. `nxdomain` : le DNS répond mais ne connaît pas le site).
    pub tag: &'static str,
}

/// Verdict final : une phrase, et ce qu'il faut faire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conclusion {
    pub level_bad: bool,
    pub summary: String,
    pub advice: String,
}

/// Maillon de la chaîne de diagnostic portant cet identifiant.
fn level_of<'a>(steps: &'a [Step], id: &str) -> Option<&'a Step> {
    steps.iter().find(|s| s.id == id)
}

/// Déduit la conclusion du premier maillon défaillant (les maillons plus loin dépendent des précédents).
pub fn conclude(steps: &[Step]) -> Conclusion {
    let get = |id: &str| level_of(steps, id).map_or(Level::Skipped, |s| s.level);
    let bad = |summary: &str, advice: &str| Conclusion {
        level_bad: true,
        summary: summary.into(),
        advice: advice.into(),
    };
    if get("card") == Level::Bad {
        return bad(
            tr("Cette machine n'a pas d'adresse IP utilisable.", "This machine has no usable IP address."),
            tr("Vérifiez le câble ou la connexion Wi-Fi, puis relancez la connexion (désactiver / réactiver la carte). Une adresse 169.254.x.x indique qu'aucun serveur DHCP n'a répondu : testez avec l'outil « Détection de serveurs DHCP ».", "Check the cable or the Wi-Fi connection, then restart the connection (disable / re-enable the card). A 169.254.x.x address means no DHCP server answered: test with the “DHCP server detector” tool."),
        );
    }
    if get("gateway") == Level::Bad {
        return bad(
            tr("Aucune passerelle (box ou routeur) n'est configurée.", "No gateway (router) is configured."),
            tr("Redémarrez la box ou le routeur, puis la connexion réseau de cette machine. Si le problème persiste, le DHCP du réseau ne distribue pas de passerelle.", "Restart the router, then the network connection of this machine. If the problem persists, the network's DHCP does not hand out a gateway."),
        );
    }
    if get("internet") == Level::Bad {
        return bad(
            tr("Le réseau local est en place, mais internet est injoignable, même par adresse IP.", "The local network is up, but the internet is unreachable, even by IP address."),
            tr("Le problème est au-delà de cette machine : redémarrez la box, vérifiez ses voyants, puis contactez le fournisseur d'accès. L'outil « Traceroute » montre où le trajet s'arrête.", "The problem lies beyond this machine: restart the router, check its lights, then contact your internet provider. The “Traceroute” tool shows where the path stops."),
        );
    }
    if get("dns") == Level::Bad && level_of(steps, "dns").is_some_and(|s| s.tag == "nxdomain") {
        return bad(
            tr("Les serveurs DNS répondent, mais ils ne connaissent pas le site de test.", "The DNS servers answer, but they do not know the test site."),
            tr("Vérifiez l'orthographe du site, puis essayez-en un autre. Si aucun site ne se résout, le DNS est défaillant ou filtre les noms (Pi-hole, contrôle parental) : changez de serveur DNS, par exemple 1.1.1.1 ou 9.9.9.9.", "Check the spelling of the site, then try another one. If no site resolves, the DNS is faulty or filters names (Pi-hole, parental controls): change the DNS server, for example 1.1.1.1 or 9.9.9.9."),
        );
    }
    if get("dns") == Level::Bad {
        return bad(
            tr("Internet fonctionne, mais aucun serveur DNS ne répond : les noms de sites ne se traduisent plus.", "The internet works, but no DNS server answers: site names can no longer be translated."),
            tr("Les sites s'ouvrent encore par adresse IP. Changez de serveur DNS (par exemple 1.1.1.1 ou 9.9.9.9), ou redémarrez l'équipement qui fait DNS (box, Pi-hole). L'outil « Test des serveurs DNS » compare les serveurs.", "Sites still open by IP address. Change the DNS server (for example 1.1.1.1 or 9.9.9.9), or restart the device that does DNS (router, Pi-hole). The “DNS test” tool compares the servers."),
        );
    }
    if get("web") == Level::Bad {
        return bad(
            tr("Les noms se résolvent, mais le site de test ne répond pas sur le port 443.", "Names resolve, but the test site does not answer on port 443."),
            tr("Un pare-feu, un proxy ou un contrôle parental bloque peut-être les connexions HTTPS. Essayez un autre site de test, puis l'outil « En-têtes HTTP et sécurité ».", "A firewall, a proxy or parental controls may be blocking HTTPS connections. Try another test site, then the “HTTP headers and security” tool."),
        );
    }
    if get("dns") == Level::Warn {
        return Conclusion {
            level_bad: false,
            summary: tr("La connexion fonctionne, mais certains serveurs DNS ne répondent pas.", "The connection works, but some DNS servers do not answer.").into(),
            advice: tr("Retirez ou remplacez le serveur DNS défaillant : il ralentit les recherches quand c'est lui qui est interrogé en premier.", "Remove or replace the faulty DNS server: it slows lookups down whenever it is queried first.").into(),
        };
    }
    if get("quality") == Level::Warn {
        return Conclusion {
            level_bad: false,
            summary: tr("La connexion fonctionne, mais elle est instable ou lente.", "The connection works, but it is unstable or slow.").into(),
            advice: tr("Pertes ou délais élevés : rapprochez-vous de la box ou passez par un câble, puis suivez la ligne dans le temps avec « Ping continu et route (MTR) ».", "Losses or high delays: move closer to the router or use a cable, then follow the line over time with “Continuous ping and route (MTR)”.").into(),
        };
    }
    if get("gateway") == Level::Warn {
        return Conclusion {
            level_bad: false,
            summary: tr("Tout fonctionne ; la passerelle ne répond simplement pas aux tests de connexion.", "Everything works; the gateway simply does not answer connection tests.").into(),
            advice: tr("C'est fréquent : beaucoup de box ignorent ces connexions. Aucune action nécessaire.", "This is common: many routers ignore these connections. No action needed.").into(),
        };
    }
    Conclusion {
        level_bad: false,
        summary: tr("Tout fonctionne : adresse, passerelle, DNS, internet et accès web répondent normalement.", "Everything works: address, gateway, DNS, internet and web access all answer normally.").into(),
        advice: tr("Si un site précis pose problème, testez-le avec « Requêtes DNS détaillées » et « Certificat TLS d'un serveur ».", "If a specific site is a problem, test it with “Detailed DNS queries” and “Server TLS certificate”.").into(),
    }
}

/// Une connexion TCP « répond » même quand elle est refusée : un refus prouve que la machine est là.
pub fn tcp_alive(result: &std::io::Result<TcpStream>) -> bool {
    match result {
        Ok(_) => true,
        Err(error) => error.kind() == ErrorKind::ConnectionRefused,
    }
}

/// Tente une connexion TCP : renvoie si elle a abouti (ou a été refusée, donc la machine répond) et le temps mis en millisecondes.
fn connect_ms(address: SocketAddr) -> (bool, Option<f64>) {
    let start = Instant::now();
    let result = TcpStream::connect_timeout(&address, TCP_TIMEOUT);
    let alive = tcp_alive(&result);
    (alive, result.ok().map(|_| start.elapsed().as_secs_f64() * 1000.0))
}

/// Construit un maillon du diagnostic.
fn step(id: &'static str, title: &'static str, level: Level, detail: impl Into<String>) -> Step {
    Step { id, title, level, detail: detail.into(), tag: "" }
}

/// Maillon « carte réseau » : une adresse IPv4 valide est-elle attribuée ?
fn check_card() -> Step {
    let addresses: Vec<std::net::Ipv4Addr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match i.addr {
            if_addrs::IfAddr::V4(v4) if !v4.ip.is_loopback() => Some(v4.ip),
            _ => None,
        })
        .collect();
    let usable: Vec<_> = addresses.iter().filter(|ip| !ip.is_link_local()).collect();
    if let Some(first) = usable.first() {
        step("card", tr("Adresse IP de la machine", "Machine IP address"), Level::Ok, tf!("{first} ({} adresse(s) IPv4)", "{first} ({} IPv4 address(es))", usable.len()))
    } else if addresses.is_empty() {
        step("card", tr("Adresse IP de la machine", "Machine IP address"), Level::Bad, tr("aucune adresse IPv4 (câble débranché, Wi-Fi coupé ?)", "no IPv4 address (cable unplugged, Wi-Fi off?)"))
    } else {
        step("card", tr("Adresse IP de la machine", "Machine IP address"), Level::Bad, tr("adresse automatique 169.254.x.x : aucun serveur DHCP n'a répondu", "automatic address 169.254.x.x: no DHCP server answered"))
    }
}

/// Maillon « passerelle » : la box ou le routeur répond-il sur l'un des ports courants ?
fn check_gateway() -> Step {
    let Some(gateway) = default_gateway() else {
        return step("gateway", tr("Passerelle (box ou routeur)", "Gateway (router)"), Level::Bad, tr("introuvable : aucune route par défaut", "not found: no default route"));
    };
    for port in [443u16, 80, 53, 22] {
        let (alive, ms) = connect_ms(SocketAddr::new(IpAddr::V4(gateway), port));
        if alive {
            let detail = ms.map_or(tf!("{gateway} répond (connexion refusée sur le port {port}, ce qui prouve qu'elle est là)", "{gateway} answers (connection refused on port {port}, which proves it is there)"), |ms| tf!("{gateway} répond en {ms:.0} ms", "{gateway} answers in {ms:.0} ms"));
            return step("gateway", tr("Passerelle (box ou routeur)", "Gateway (router)"), Level::Ok, detail);
        }
    }
    step("gateway", tr("Passerelle (box ou routeur)", "Gateway (router)"), Level::Warn, tf!("{gateway} ne répond à aucune connexion de test (souvent normal)", "{gateway} does not answer any test connection (often normal)"))
}

/// Maillon « DNS » : les serveurs configurés répondent-ils et résolvent-ils le site de test ?
fn check_dns(site: &str) -> Step {
    let servers = dns_servers();
    if servers.is_empty() {
        return step("dns", tr("Serveurs DNS", "DNS servers"), Level::Bad, tr("aucun serveur DNS configuré", "no DNS server configured"));
    }
    let mut answered = Vec::new();
    let mut failed = Vec::new();
    let mut unknown = 0;
    for server in &servers {
        match dns_test::query(SocketAddr::new(IpAddr::V4(*server), 53), site, DNS_TIMEOUT) {
            Reply::Answer { elapsed, .. } => answered.push(tf!("{server} ({} ms)", "{server} ({} ms)", elapsed.as_millis())),
            Reply::NotFound { .. } => {
                unknown += 1;
                failed.push(tf!("{server} (« {site} » inconnu)", "{server} (“{site}” unknown)"));
            }
            Reply::Timeout => failed.push(tf!("{server} (pas de réponse)", "{server} (no reply)")),
            Reply::Failed(why) => failed.push(tf!("{server} ({why})", "{server} ({why})")),
        }
    }
    let total = servers.len();
    let only_unknown = answered.is_empty() && unknown == total;
    let (level, head) = if only_unknown {
        (Level::Bad, tf!("les {total} serveur(s) répondent mais ne connaissent pas « {site} »", "all {total} server(s) answer but do not know “{site}”"))
    } else if answered.is_empty() {
        (Level::Bad, tf!("aucun des {total} serveur(s) ne répond", "none of the {total} server(s) answers"))
    } else if failed.is_empty() {
        (Level::Ok, tf!("{total} serveur(s) sur {total} répondent", "{total} of {total} server(s) answer"))
    } else {
        (Level::Warn, tf!("{} serveur(s) sur {total} répondent", "{} of {total} server(s) answer", answered.len()))
    };
    let mut detail = head;
    if !answered.is_empty() {
        detail += &tf!(" : {}", ": {}", answered.join(", "));
    }
    if !failed.is_empty() {
        detail += &tf!(" ; en échec : {}", ", failed: {}", failed.join(", "));
    }
    let mut result = step("dns", tr("Serveurs DNS", "DNS servers"), level, detail);
    if only_unknown {
        result.tag = "nxdomain";
    }
    result
}

/// Maillon « Internet » : des adresses de référence sont-elles joignables, sans passer par le DNS ?
fn check_internet() -> Step {
    let mut best: Option<(String, f64)> = None;
    let mut reached = 0;
    for address in INTERNET_ADDRESSES {
        let socket: SocketAddr = address.parse().expect("adresse de référence valide");
        let (alive, ms) = connect_ms(socket);
        if alive {
            reached += 1;
            if let Some(ms) = ms {
                if best.as_ref().is_none_or(|(_, b)| ms < *b) {
                    best = Some((address.to_string(), ms));
                }
            }
        }
    }
    match (reached, best) {
        (0, _) => step("internet", tr("Internet par adresse IP", "Internet by IP address"), Level::Bad, tr("ni 1.1.1.1 ni 8.8.8.8 ne répondent", "neither 1.1.1.1 nor 8.8.8.8 answers")),
        (n, Some((address, ms))) => step("internet", tr("Internet par adresse IP", "Internet by IP address"), Level::Ok, tf!("{n} adresse(s) de référence sur {} répondent ; {address} en {ms:.0} ms", "{n} of {} reference address(es) answer; {address} in {ms:.0} ms", INTERNET_ADDRESSES.len())),
        (n, None) => step("internet", tr("Internet par adresse IP", "Internet by IP address"), Level::Ok, tf!("{n} adresse(s) de référence répondent", "{n} reference address(es) answer")),
    }
}

/// Maillon « web » : le site de test se résout-il et accepte-t-il une connexion sur le port 443 ?
fn check_web(site: &str) -> Step {
    let address = format!("{site}:443");
    let resolved = address.to_socket_addrs().ok().and_then(|mut a| a.next());
    let Some(socket) = resolved else {
        return step("web", tr("Résolution et accès web", "Resolution and web access"), Level::Bad, tf!("« {site} » ne se résout pas avec le DNS de la machine", "“{site}” does not resolve with the machine's DNS"));
    };
    let (alive, ms) = connect_ms(socket);
    if alive {
        let detail = ms.map_or(tf!("{site} → {} (connexion refusée mais la machine répond)", "{site} → {} (connection refused but the machine answers)", socket.ip()), |ms| tf!("{site} → {} en {ms:.0} ms", "{site} → {} in {ms:.0} ms", socket.ip()));
        step("web", tr("Résolution et accès web", "Resolution and web access"), Level::Ok, detail)
    } else {
        step("web", tr("Résolution et accès web", "Resolution and web access"), Level::Bad, tf!("{site} → {} ne répond pas sur le port 443", "{site} → {} does not answer on port 443", socket.ip()))
    }
}

/// Maillon « qualité » : pertes et latence sur une série de mesures vers Internet.
fn check_quality() -> Step {
    let samples = probe(INTERNET_ADDRESSES[0], QUALITY_SAMPLES, || {});
    let received: Vec<f64> = samples.iter().flatten().copied().collect();
    let sent = samples.len() as u64;
    let lost = sent - received.len() as u64;
    if received.is_empty() {
        return step("quality", tr("Qualité de la liaison", "Link quality"), Level::Skipped, tr("aucune mesure reçue", "no measurement received"));
    }
    let mean = received.iter().sum::<f64>() / received.len() as f64;
    let jitter = if received.len() > 1 {
        received.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (received.len() - 1) as f64
    } else {
        0.0
    };
    let loss_percent = lost * 100 / sent.max(1);
    let level = if loss_percent >= LOSS_WARN_PERCENT || mean > SLOW_MS || jitter > JITTER_WARN_MS { Level::Warn } else { Level::Ok };
    step("quality", tr("Qualité de la liaison", "Link quality"), level, tf!("{lost} perte(s) sur {sent} (moyenne {mean:.0} ms, gigue {jitter:.0} ms)", "{lost} loss(es) out of {sent} (mean {mean:.0} ms, jitter {jitter:.0} ms)"))
}

/// Maillon non testé, avec la raison (un maillon précédent est défaillant).
fn skipped(id: &'static str, title: &'static str, why: &str) -> Step {
    step(id, title, Level::Skipped, why)
}

/// Nettoie le nom de site saisi (retire `https://` et le `/` final) et vérifie qu'il est valide.
fn clean_site(text: &str) -> Result<String, UtilityError> {
    let site = text.trim().trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/').to_string();
    let valid = !site.is_empty()
        && site.len() <= 253
        && site.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && site.contains('.');
    if valid {
        Ok(site)
    } else {
        Err(UtilityError::InvalidInput(tr("Saisissez un nom de site valide, par exemple wikipedia.org.", "Enter a valid site name, for example wikipedia.org.").into()))
    }
}

impl Utility for NetworkDiagnosis {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "network_diagnosis",
            tr("Diagnostic réseau en un clic", "One-click network diagnosis"),
            tr("Vérifie dans l'ordre l'adresse IP, la passerelle, les serveurs DNS, internet et l'accès web, mesure la qualité de la liaison et conclut en une phrase : où est le problème et quoi faire.", "Checks in order the IP address, the gateway, the DNS servers, the internet and web access, measures the link quality and concludes in one sentence: where the problem is and what to do."),
            "Réseau",
        ).watchable()
        .order(15)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::text("site", tr("Site de test", "Test site"))
            .default_value(json!("www.wikipedia.org"))
            .placeholder(tr("exemple.com", "example.com"))]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let site = clean_site(&input.string("site"))?;
        let stage = |n: f64, text: &str| progress(ProgressUpdate::new(n / 6.0, text.to_string()));

        let mut steps = Vec::new();
        stage(0.0, tr("Adresse IP de la machine…", "Machine IP address…"));
        steps.push(check_card());
        stage(1.0, tr("Passerelle…", "Gateway…"));
        let card_ok = steps[0].level != Level::Bad;
        steps.push(if card_ok { check_gateway() } else { skipped("gateway", tr("Passerelle (box ou routeur)", "Gateway (router)"), tr("non testée", "not tested")) });
        stage(2.0, tr("Serveurs DNS…", "DNS servers…"));
        steps.push(if card_ok { check_dns(&site) } else { skipped("dns", tr("Serveurs DNS", "DNS servers"), tr("non testés", "not tested")) });
        stage(3.0, tr("Internet par adresse IP…", "Internet by IP address…"));
        steps.push(if card_ok { check_internet() } else { skipped("internet", tr("Internet par adresse IP", "Internet by IP address"), tr("non testé", "not tested")) });
        stage(4.0, tr("Résolution et accès web…", "Resolution and web access…"));
        let internet_ok = steps[3].level == Level::Ok;
        steps.push(if internet_ok { check_web(&site) } else { skipped("web", tr("Résolution et accès web", "Resolution and web access"), tr("non testé : internet injoignable", "not tested: internet unreachable")) });
        stage(5.0, tr("Qualité de la liaison…", "Link quality…"));
        steps.push(if internet_ok { check_quality() } else { skipped("quality", tr("Qualité de la liaison", "Link quality"), tr("non testée : internet injoignable", "not tested: internet unreachable")) });

        let conclusion = conclude(&steps);
        let mut grid = Grid::new(&[tr("Maillon", "Link"), tr("État", "State"), tr("Détail", "Detail")]);
        for s in &steps {
            grid.push(vec![s.title.to_string(), s.level.label().to_string(), s.detail.clone()]);
        }
        let verdict = if conclusion.level_bad { tr("PROBLÈME", "PROBLEM") } else { tr("Tout va bien", "All good") };
        Ok(Output::table(vec![
            (tr("Verdict", "Verdict"), verdict.to_string()),
            (tr("Conclusion", "Conclusion"), conclusion.summary),
            (tr("À faire", "To do"), conclusion.advice),
        ])
        .with_grid(grid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn steps(levels: [Level; 6]) -> Vec<Step> {
        ["card", "gateway", "dns", "internet", "web", "quality"]
            .iter()
            .zip(levels)
            .map(|(id, level)| step(id, "t", level, ""))
            .collect()
    }

    #[test]
    fn the_conclusion_follows_the_language() {
        use multitool_core::i18n::{with_lang, Lang};
        use Level::{Bad, Ok, Skipped};
        let english = with_lang(Lang::En, || conclude(&steps([Ok, Ok, Ok, Bad, Skipped, Skipped])));
        assert!(english.level_bad && english.summary.contains("internet is unreachable"), "{english:?}");
        let healthy = with_lang(Lang::En, || conclude(&steps([Ok; 6])));
        assert!(healthy.summary.starts_with("Everything works"), "{healthy:?}");
        assert_eq!(with_lang(Lang::En, || Level::Warn.label()), "Needs attention");
        assert_eq!(with_lang(Lang::Fr, || Level::Warn.label()), "À surveiller");
    }

    #[test]
    fn healthy_connection_says_everything_works() {
        let c = conclude(&steps([Level::Ok; 6]));
        assert!(!c.level_bad && c.summary.starts_with("Tout fonctionne"));
    }

    #[test]
    fn first_failing_link_decides_the_verdict() {
        use Level::{Bad, Ok, Skipped};
        assert!(conclude(&steps([Bad, Skipped, Skipped, Skipped, Skipped, Skipped])).summary.contains("pas d'adresse IP"));
        assert!(conclude(&steps([Ok, Bad, Ok, Ok, Ok, Ok])).summary.contains("passerelle"));
        assert!(conclude(&steps([Ok, Ok, Ok, Bad, Skipped, Skipped])).summary.contains("internet est injoignable"));
        let dns = conclude(&steps([Ok, Ok, Bad, Ok, Skipped, Ok]));
        assert!(dns.level_bad && dns.summary.contains("DNS") && dns.advice.contains("1.1.1.1"));
        assert!(conclude(&steps([Ok, Ok, Ok, Ok, Bad, Ok])).summary.contains("port 443"));
    }

    #[test]
    fn dns_that_answers_but_does_not_know_the_site_is_explained() {
        let mut list = steps([Level::Ok, Level::Ok, Level::Bad, Level::Ok, Level::Skipped, Level::Ok]);
        list[2].tag = "nxdomain";
        let c = conclude(&list);
        assert!(c.level_bad && c.summary.contains("ne connaissent pas"), "{c:?}");
    }

    #[test]
    fn warnings_are_not_problems() {
        use Level::{Ok, Warn};
        let partial_dns = conclude(&steps([Ok, Ok, Warn, Ok, Ok, Ok]));
        assert!(!partial_dns.level_bad && partial_dns.summary.contains("certains serveurs DNS"));
        let unstable = conclude(&steps([Ok, Ok, Ok, Ok, Ok, Warn]));
        assert!(!unstable.level_bad && unstable.summary.contains("instable"));
        let silent_gateway = conclude(&steps([Ok, Warn, Ok, Ok, Ok, Ok]));
        assert!(!silent_gateway.level_bad && silent_gateway.advice.contains("Aucune action"));
    }

    #[test]
    fn refused_connection_counts_as_alive() {
        let refused: std::io::Result<TcpStream> = Err(std::io::Error::from(ErrorKind::ConnectionRefused));
        let timeout: std::io::Result<TcpStream> = Err(std::io::Error::from(ErrorKind::TimedOut));
        assert!(tcp_alive(&refused));
        assert!(!tcp_alive(&timeout));
    }

    #[test]
    fn site_names_are_validated() {
        assert_eq!(clean_site(" https://exemple.com/ ").unwrap(), "exemple.com");
        assert!(clean_site("pas un site").is_err());
        assert!(clean_site("").is_err());
        assert!(clean_site("sans-point").is_err());
    }
}
