//! « Test de fuite DNS et IP » : vérifie, surtout quand un VPN est actif, que rien ne sort en dehors du tunnel.
//!
//! Trois constats :
//! 1. **Adresse publique IPv4** : qui la fournit (opérateur, pays) ?
//! 2. **Adresse publique IPv6** : si elle existe, appartient-elle au même réseau que l'IPv4 ? Un VPN qui ne gère que
//!    l'IPv4 laisse souvent sortir l'IPv6 par l'opérateur réel (« fuite IPv6 »).
//! 3. **Résolveurs DNS réellement vus d'internet** : on interroge chaque serveur DNS configuré sur le nom
//!    `whoami.akamai.net`, dont la réponse est l'adresse du résolveur qui a contacté le serveur faisant autorité.
//!    On localise ensuite cette adresse : si elle appartient à un autre réseau que l'adresse publique alors qu'un VPN
//!    est actif, les noms de sites visités sont visibles de l'opérateur (« fuite DNS »).
//!
//! La collecte (réseau) et le verdict ([`assess`]) sont séparés : le verdict est testé sur des données écrites à la main.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};

use super::ip_geolocation::{fetch_geo, Geo};
use super::network_diagnostics::connection_info::{dns_servers, vpn_summary};
use super::network_diagnostics::dns_test::{self, Reply};

/// Enregistre l'utilitaire dans le registre.
pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(LeakTest));
}

/// Utilitaire « Test de fuite DNS et IP ».
pub struct LeakTest;

/// Nom dont la réponse est l'adresse du résolveur DNS vu par le serveur faisant autorité (service d'Akamai).
const WHOAMI_NAME: &str = "whoami.akamai.net";
/// Service renvoyant l'adresse IPv6 publique (échoue s'il n'y a pas d'IPv6 vers internet).
const IPV6_SERVICE: &str = "https://api6.ipify.org";
const DNS_TIMEOUT: Duration = Duration::from_secs(3);

/// Gravité d'un constat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// Rien d'anormal.
    Ok,
    /// Information à connaître.
    Info,
    /// Fuite probable.
    Leak,
}

/// Un constat : titre, gravité, explication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
}

impl Finding {
    fn new(level: Level, title: &str, detail: impl Into<String>) -> Self {
        Self { level, title: title.into(), detail: detail.into() }
    }
}

/// Un résolveur DNS configuré et ce qu'on a appris de lui.
#[derive(Debug, Clone, Default)]
pub struct Resolver {
    /// Serveur interrogé (adresse configurée sur la machine).
    pub server: String,
    /// Adresse vue par internet pour ce résolveur (`None` s'il n'a pas répondu).
    pub seen_as: Option<String>,
    /// Localisation et réseau de cette adresse.
    pub geo: Option<Geo>,
}

/// Réseau d'un résultat de géolocalisation : « Orange (AS3215, France) ».
pub fn network_label(geo: &Geo) -> String {
    let name = if geo.isp.is_empty() { &geo.org } else { &geo.isp };
    let asn = geo.asn.map(|a| format!("AS{a}")).unwrap_or_default();
    let country = if geo.country.is_empty() { String::new() } else { format!(", {}", geo.country) };
    match (name.is_empty(), asn.is_empty()) {
        (true, true) => tr("réseau inconnu", "unknown network").to_string(),
        (false, true) => format!("{name}{country}"),
        (true, false) => format!("{asn}{country}"),
        (false, false) => format!("{name} ({asn}{country})"),
    }
}

/// Deux adresses sont-elles sur le même réseau (même numéro d'AS, ou à défaut même nom d'opérateur) ?
fn same_network(a: &Geo, b: &Geo) -> bool {
    match (a.asn, b.asn) {
        (Some(x), Some(y)) if x > 0 && y > 0 => x == y,
        _ => !a.isp.is_empty() && a.isp.eq_ignore_ascii_case(&b.isp),
    }
}

/// Tire les constats des données collectées. `vpn` : une carte de tunnel est présente.
pub fn assess(vpn: bool, public: Option<&Geo>, public_v6: Option<&Geo>, resolvers: &[Resolver]) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(public) = public else {
        out.push(Finding::new(Level::Info, tr("Adresse publique inconnue", "Public address unknown"), tr("Impossible de joindre le service de localisation (pas d'accès à internet ?) : le test ne peut pas conclure.", "Cannot reach the location service (no internet access?): the test cannot conclude.")));
        return out;
    };
    out.push(Finding::new(
        Level::Info,
        tr("Adresse publique IPv4", "Public IPv4 address"),
        format!("{} — {}", public.ip, network_label(public)),
    ));
    if vpn {
        out.push(Finding::new(Level::Info, "VPN", tr("Une carte de type tunnel est présente : le test compare les réseaux vus par internet à celui de votre adresse publique.", "A tunnel-type adapter is present: the test compares the networks seen by the internet with that of your public address.")));
    }

    match public_v6 {
        Some(v6) if !same_network(v6, public) && vpn => out.push(Finding::new(
            Level::Leak,
            tr("Fuite IPv6 probable", "Probable IPv6 leak"),
            tf!(
                "Votre IPv6 ({}) sort par {} alors que votre IPv4 sort par {} : le VPN ne protège que l'IPv4. Désactivez l'IPv6 ou utilisez un VPN qui le gère.", "Your IPv6 ({}) leaves through {} while your IPv4 leaves through {}: the VPN only protects IPv4. Disable IPv6 or use a VPN that handles it.",
                v6.ip,
                network_label(v6),
                network_label(public)
            ),
        )),
        Some(v6) => out.push(Finding::new(Level::Ok, "IPv6", tf!("{} — {} (même réseau que l'IPv4, ou pas de VPN).", "{} — {} (same network as IPv4, or no VPN).", v6.ip, network_label(v6)))),
        None => out.push(Finding::new(Level::Ok, "IPv6", tr("Pas d'adresse IPv6 publique : aucune fuite possible de ce côté.", "No public IPv6 address: no leak possible on that side."))),
    }

    let answered: Vec<&Resolver> = resolvers.iter().filter(|r| r.geo.is_some()).collect();
    if resolvers.is_empty() {
        out.push(Finding::new(Level::Info, tr("Serveurs DNS", "DNS servers"), tr("Aucun serveur DNS configuré n'a été trouvé.", "No configured DNS server was found.")));
    } else if answered.is_empty() {
        out.push(Finding::new(Level::Info, tr("Serveurs DNS", "DNS servers"), tr("Aucun serveur DNS n'a permis d'identifier le résolveur vu d'internet (réponses bloquées ou filtrées).", "No DNS server made it possible to identify the resolver as seen from the internet (answers blocked or filtered).")));
    }
    for resolver in answered {
        let geo = resolver.geo.as_ref().expect("filtré ci-dessus");
        let label = tf!("{} (vu comme {})", "{} (seen as {})", resolver.server, geo.ip);
        if same_network(geo, public) {
            out.push(Finding::new(Level::Ok, tr("Résolveur DNS", "DNS resolver"), tf!("{label} — {} : même réseau que votre adresse publique.", "{label} — {}: same network as your public address.", network_label(geo))));
        } else if vpn {
            out.push(Finding::new(
                Level::Leak,
                tr("Fuite DNS probable", "Probable DNS leak"),
                tf!(
                    "Le serveur {label} appartient à {} alors que votre trafic sort par {} : vos requêtes DNS ne passent pas par le tunnel. Réglez le DNS du VPN, ou activez l'option « bloquer les fuites DNS ».", "The server {label} belongs to {} while your traffic leaves through {}: your DNS queries do not go through the tunnel. Set the VPN's DNS, or enable the “block DNS leaks” option.",
                    network_label(geo),
                    network_label(public)
                ),
            ));
        } else {
            out.push(Finding::new(
                Level::Info,
                tr("Résolveur DNS tiers", "Third-party DNS resolver"),
                tf!("{label} — {} : ce réseau voit les noms de sites que vous visitez (normal avec un DNS public comme Google ou Cloudflare).", "{label} — {}: this network sees the names of the sites you visit (normal with a public DNS such as Google or Cloudflare).", network_label(geo)),
            ));
        }
    }
    out
}

/// Adresse IPv6 publique, si la machine en a une qui sort vers internet.
fn public_ipv6() -> Option<String> {
    let config = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(5))).build();
    let agent = ureq::Agent::new_with_config(config);
    let text = agent.get(IPV6_SERVICE).call().ok()?.body_mut().read_to_string().ok()?;
    let text = text.trim().to_string();
    text.parse::<std::net::Ipv6Addr>().ok().map(|_| text)
}

/// Interroge un serveur DNS configuré et localise le résolveur qu'il utilise.
fn probe_resolver(base: &str, server: IpAddr) -> Resolver {
    let mut resolver = Resolver { server: server.to_string(), ..Resolver::default() };
    if let Reply::Answer { ips, .. } = dns_test::query(SocketAddr::new(server, 53), WHOAMI_NAME, DNS_TIMEOUT) {
        if let Some(ip) = ips.first() {
            resolver.seen_as = Some(ip.to_string());
            resolver.geo = fetch_geo(base, Some(&ip.to_string())).ok();
        }
    }
    resolver
}

impl Utility for LeakTest {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "leak_test",
            tr("Test de fuite DNS et IP", "DNS and IP leak test"),
            tr("Vérifie, avec ou sans VPN, qui voit votre adresse IPv4, votre IPv6 et vos requêtes DNS, et détecte les fuites qui contournent le tunnel.", "Checks, with or without a VPN, who sees your IPv4 address, your IPv6 and your DNS queries, and detects the leaks that bypass the tunnel."),
            "Internet",
        ).watchable()
        .order(30)
    }

    fn fields(&self) -> Vec<Field> {
        Vec::new()
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        // Même variable que la géolocalisation : permet de remplacer le service (tests, démonstration).
        let base = std::env::var("MULTITOOL_GEO_URL").unwrap_or_else(|_| "https://ipwho.is".to_string());
        let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
        let vpn = vpn_summary(&interfaces).is_some();
        let public = fetch_geo(&base, None).ok();
        let public_v6 = public_ipv6().and_then(|ip| fetch_geo(&base, Some(&ip)).ok());
        let resolvers: Vec<Resolver> = dns_servers().into_iter().map(|ip| probe_resolver(&base, IpAddr::V4(ip))).collect();
        Ok(report(vpn, public.as_ref(), public_v6.as_ref(), &resolvers))
    }
}

/// Mise en forme du résultat.
pub fn report(vpn: bool, public: Option<&Geo>, public_v6: Option<&Geo>, resolvers: &[Resolver]) -> Output {
    let findings = assess(vpn, public, public_v6, resolvers);
    let leaks = findings.iter().filter(|f| f.level == Level::Leak).count();
    let verdict = match (public.is_some(), leaks) {
        (false, _) => tr("Test impossible sans accès à internet.", "Test impossible without internet access.").to_string(),
        (true, 0) => tr("Aucune fuite détectée.", "No leak detected.").to_string(),
        (true, n) => tf!("{n} fuite(s) probable(s) détectée(s) : voir le détail.", "{n} probable leak(s) detected: see the details."),
    };
    let mut grid = Grid::new(&[tr("Résultat", "Result"), tr("Contrôle", "Check"), tr("Constat", "Finding")]);
    for f in &findings {
        let label = match f.level {
            Level::Ok => "OK",
            Level::Info => tr("Info", "Info"),
            Level::Leak => tr("FUITE", "LEAK"),
        };
        grid.push(vec![label.into(), f.title.clone(), f.detail.clone()]);
    }
    let mut table = vec![(tr("Verdict", "Verdict").to_string(), verdict), (tr("VPN détecté", "VPN detected").to_string(), if vpn { tr("oui", "yes") } else { tr("non", "no") }.to_string())];
    if let Some(p) = public {
        table.push((tr("Adresse publique", "Public address").to_string(), p.ip.clone()));
    }
    Output::table(table).with_grid(grid).with_text(
        tr("Principe : l'adresse du résolveur DNS est obtenue en interrogeant « whoami.akamai.net ». Un VPN actif doit faire passer à la fois votre trafic et vos requêtes DNS par le tunnel ; \
         si l'un des deux sort par votre opérateur réel, il y a fuite. Sans VPN, le test indique simplement qui voit vos requêtes. \
         Les adresses interrogées (la vôtre, celles des résolveurs) sont transmises au service ipwho.is pour être localisées.", "Principle: the DNS resolver's address is obtained by querying “whoami.akamai.net”. An active VPN must route both your traffic and your DNS queries through the tunnel; if either one leaves through your real operator, there is a leak. Without a VPN, the test simply tells you who sees your queries. The addresses queried (yours, those of the resolvers) are sent to the ipwho.is service to be located."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geo(ip: &str, asn: u64, isp: &str, country: &str) -> Geo {
        Geo { ip: ip.into(), asn: Some(asn), isp: isp.into(), org: isp.into(), country: country.into(), ..Geo::default() }
    }

    fn levels(findings: &[Finding]) -> Vec<Level> {
        findings.iter().map(|f| f.level).collect()
    }

    #[test]
    fn a_resolver_on_another_network_is_a_leak_only_with_a_vpn() {
        let vpn_exit = geo("185.1.1.1", 9009, "M247", "Suisse");
        let isp_dns = Resolver { server: "192.168.1.1".into(), seen_as: Some("80.12.0.1".into()), geo: Some(geo("80.12.0.1", 3215, "Orange", "France")) };
        let with_vpn = assess(true, Some(&vpn_exit), None, std::slice::from_ref(&isp_dns));
        let leak = with_vpn.iter().find(|f| f.level == Level::Leak).expect("fuite DNS");
        assert_eq!(leak.title, "Fuite DNS probable");
        assert!(leak.detail.contains("Orange (AS3215, France)") && leak.detail.contains("M247 (AS9009, Suisse)"));
        let without_vpn = assess(false, Some(&vpn_exit), None, &[isp_dns]);
        assert!(!levels(&without_vpn).contains(&Level::Leak));
        assert!(without_vpn.iter().any(|f| f.title == "Résolveur DNS tiers"));
    }

    #[test]
    fn a_resolver_on_the_same_network_is_fine() {
        let public = geo("1.2.3.4", 3215, "Orange", "France");
        let dns = Resolver { server: "192.168.1.1".into(), seen_as: Some("80.12.0.1".into()), geo: Some(geo("80.12.0.1", 3215, "Orange", "France")) };
        let findings = assess(true, Some(&public), None, &[dns]);
        assert!(!levels(&findings).contains(&Level::Leak));
        assert!(findings.iter().any(|f| f.title == "Résolveur DNS" && f.level == Level::Ok));
    }

    #[test]
    fn ipv6_on_another_network_is_a_leak_with_a_vpn() {
        let v4 = geo("185.1.1.1", 9009, "M247", "Suisse");
        let v6 = geo("2a01:e0a::1", 12322, "Free", "France");
        let findings = assess(true, Some(&v4), Some(&v6), &[]);
        assert!(findings.iter().any(|f| f.title == "Fuite IPv6 probable"));
        let no_vpn = assess(false, Some(&v4), Some(&v6), &[]);
        assert!(!levels(&no_vpn).contains(&Level::Leak));
        let none = assess(true, Some(&v4), None, &[]);
        assert!(none.iter().any(|f| f.title == "IPv6" && f.level == Level::Ok));
    }

    #[test]
    fn networks_are_compared_by_asn_then_by_operator_name() {
        assert!(same_network(&geo("a", 3215, "Orange", ""), &geo("b", 3215, "Autre nom", "")));
        assert!(!same_network(&geo("a", 3215, "Orange", ""), &geo("b", 9009, "Orange", "")));
        let unknown = Geo { isp: "Free".into(), ..Geo::default() };
        let same = Geo { isp: "FREE".into(), ..Geo::default() };
        assert!(same_network(&unknown, &same));
        assert!(!same_network(&Geo::default(), &Geo::default()), "deux inconnus ne sont pas « le même réseau »");
    }

    #[test]
    fn without_internet_the_test_says_it_cannot_conclude() {
        let findings = assess(false, None, None, &[]);
        assert_eq!(findings.len(), 1);
        let out = report(false, None, None, &[]);
        assert_eq!(out.table[0].value, "Test impossible sans accès à internet.");
    }

    #[test]
    fn the_report_counts_leaks_in_its_verdict() {
        let v4 = geo("185.1.1.1", 9009, "M247", "Suisse");
        let dns = Resolver { server: "192.168.1.1".into(), seen_as: Some("80.12.0.1".into()), geo: Some(geo("80.12.0.1", 3215, "Orange", "France")) };
        let out = report(true, Some(&v4), None, &[dns]);
        assert_eq!(out.table[0].value, "1 fuite(s) probable(s) détectée(s) : voir le détail.");
        let grid = out.grid.unwrap();
        assert!(grid.rows.iter().any(|r| r[0] == "FUITE"));
        assert_eq!(out.table[2].value, "185.1.1.1");
    }

    #[test]
    fn the_network_label_degrades_gracefully() {
        assert_eq!(network_label(&geo("a", 3215, "Orange", "France")), "Orange (AS3215, France)");
        assert_eq!(network_label(&Geo::default()), "réseau inconnu");
        assert_eq!(network_label(&Geo { isp: "Free".into(), ..Geo::default() }), "Free");
    }

    #[test]
    fn the_english_report_has_english_findings() {
        use multitool_core::i18n::{with_lang, Lang};
        let v4 = geo("185.1.1.1", 9009, "M247", "Switzerland");
        let dns = Resolver { server: "192.168.1.1".into(), seen_as: Some("80.12.0.1".into()), geo: Some(geo("80.12.0.1", 3215, "Orange", "France")) };
        let out = with_lang(Lang::En, || report(true, Some(&v4), None, &[dns]));
        assert_eq!(out.table[0].value, "1 probable leak(s) detected: see the details.");
        let grid = out.grid.unwrap();
        assert!(grid.rows.iter().any(|r| r[0] == "LEAK" && r[1] == "Probable DNS leak"), "{:?}", grid.rows);
        assert_eq!(grid.columns, ["Result", "Check", "Finding"]);
        let out = with_lang(Lang::En, || report(false, None, None, &[]));
        assert_eq!(out.table[0].value, "Test impossible without internet access.");
    }
}
