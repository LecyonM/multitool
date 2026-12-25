//! « Scanner de ports » : cherche les ports TCP ouverts d'une machine (jusqu'aux 65 535).
//!
//! Chaque port reçoit un verdict :
//! - **ouvert** : la connexion aboutit ;
//! - **fermé** : la machine refuse aussitôt la connexion ;
//! - **sans réponse** : aucune réponse avant le délai (pare-feu, machine éteinte).

use std::io::{ErrorKind, Read};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{
    Field, Grid, Input, Output, ProgressUpdate, Utility, UtilityError, UtilityInfo,
};
use serde_json::json;

use super::format_duration;
use super::nmap_xml;
use super::pool::run_parallel;
use super::services::{risk, service_name};
use super::targets::{is_private, parse_ports, resolve};
use super::versions;

/// Reste sous la limite de 256 fichiers ouverts par défaut de macOS.
const WORKERS: usize = 128;

pub struct PortScanner;

enum Verdict {
    Open(String),
    Closed,
    NoAnswer,
}

impl Utility for PortScanner {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "port_scanner",
            tr("Scanner de ports", "Port scanner"),
            tr("Teste les ports TCP d'une machine (de quelques-uns aux 65 535) et liste ceux qui sont ouverts.", "Tests the TCP ports of a machine (from a few to all 65,535) and lists the open ones."),
            "Réseau",
        ).watchable().order(100)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("host", tr("Adresse IP ou nom de la machine", "IP address or machine name"))
                .placeholder(tr("192.168.1.10 ou 127.0.0.1", "192.168.1.10 or 127.0.0.1")),
            Field::text("ports", tr("Ports à tester (1-1024, 22,80,443, « tous », ou un profil : courants, web, bases, admin)", "Ports to test (1-1024, 22,80,443, “all”, or a profile: common, web, databases, admin)"))
                .default_value(json!("1-1024")),
            Field::number("timeout", tr("Délai d'attente par port (millisecondes)", "Wait time per port (milliseconds)"))
                .range(50.0, 10_000.0)
                .default_value(json!(600)),
            Field::checkbox(
                "confirm_public",
                tr("J'ai l'autorisation de scanner cette machine (obligatoire hors réseau local)", "I am authorised to scan this machine (required outside the local network)"),
            ),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(
        &self,
        input: &Input,
        progress: &dyn Fn(ProgressUpdate),
    ) -> Result<Output, UtilityError> {
        let request = Request::from_input(input)?;
        let started = Instant::now();
        let started_at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let tally = scan(&request, progress);
        let elapsed = started.elapsed().as_secs_f64();

        let mut output = Output::table(vec![
            (tr("Machine", "Machine").to_string(), request.address.to_string()),
            (tr("Ports testés", "Ports tested").to_string(), request.ports.len().to_string()),
            (tr("Ports ouverts", "Open ports").to_string(), tally.open.len().to_string()),
            (tr("Ports fermés", "Closed ports").to_string(), tally.closed.to_string()),
            (tr("Sans réponse", "No answer").to_string(), tally.no_answer.to_string()),
            (tr("Durée", "Duration").to_string(), format_duration(elapsed)),
        ]);
        if tally.open.is_empty() {
            let reason = if tally.no_answer == request.ports.len() {
                tr("Aucune réponse : la machine est éteinte, injoignable ou protégée par un pare-feu.", "No answer: the machine is off, unreachable or protected by a firewall.")
            } else {
                tr("Aucun port ouvert parmi ceux testés.", "No open port among those tested.")
            };
            output = output.with_text(reason);
        } else {
            let findings = findings(&tally.open);
            let notes = notes(&findings, tally.no_answer);
            output = output.with_grid(findings.grid).with_text(notes.join("\n\n"));
        }
        let xml = nmap_xml::render(&request.nmap_scan(&tally, started_at, elapsed), &jiff::tz::TimeZone::system());
        output = output.with_download(tr("Exporter en XML Nmap", "Export as Nmap XML"), "xml", tr("Fichier XML au format Nmap", "XML file in Nmap format"), xml);
        progress(ProgressUpdate::new(1.0, tr("Scan terminé", "Scan finished")));
        Ok(output)
    }
}

/// Ce que l'utilisateur a demandé, une fois la saisie vérifiée.
struct Request {
    host: String,
    address: IpAddr,
    /// Texte des ports tel que saisi (repris dans le fichier Nmap).
    spec: String,
    ports: Vec<u16>,
    timeout: Duration,
}

impl Request {
    /// Vérifie la saisie : machine connue, réseau privé ou autorisation cochée, liste de ports valide.
    fn from_input(input: &Input) -> Result<Self, UtilityError> {
        let host = input.string("host").trim().to_string();
        if host.is_empty() {
            return Err(UtilityError::InvalidInput(
                tr("Indiquez l'adresse IP ou le nom de la machine à scanner.", "Enter the IP address or name of the machine to scan.").into(),
            ));
        }
        let address = host
            .parse::<IpAddr>()
            .ok()
            .or_else(|| resolve(&host))
            .ok_or_else(|| {
                UtilityError::InvalidInput(tf!(
                    "« {host} » n'est ni une adresse IP ni un nom de machine connu.", "“{host}” is neither an IP address nor a known machine name."
                ))
            })?;
        if !is_private(address) && !input.bool("confirm_public") {
            return Err(UtilityError::InvalidInput(tf!(
                "{address} n'est pas dans un réseau privé. Scannez uniquement une machine qui vous appartient ou dont vous avez l'autorisation, puis cochez la case d'autorisation.", "{address} is not in a private network. Only scan a machine that belongs to you or that you are authorised to scan, then tick the authorisation box."
            )));
        }
        let spec = input.string("ports").trim().to_string();
        let ports = parse_ports(&input.string("ports"))?;
        let timeout = Duration::from_millis(
            input
                .number("timeout")
                .filter(|ms| (50.0..=10_000.0).contains(ms))
                .unwrap_or(600.0) as u64,
        );
        Ok(Self { host, address, spec, ports, timeout })
    }

    /// Description du scan pour le fichier au format Nmap.
    fn nmap_scan<'a>(&'a self, tally: &'a Tally, started: i64, elapsed_secs: f64) -> nmap_xml::Scan<'a> {
        nmap_xml::Scan {
            address: self.address,
            hostname: self.host.parse::<IpAddr>().is_err().then_some(self.host.as_str()),
            spec: &self.spec,
            tested: self.ports.len(),
            open: &tally.open,
            closed: tally.closed,
            filtered: tally.no_answer,
            started,
            elapsed_secs,
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}

/// Résultat brut d'un scan : ports ouverts (avec leur bannière) triés, nombre de ports fermés et sans réponse.
struct Tally {
    open: Vec<(u16, String)>,
    closed: usize,
    no_answer: usize,
}

/// Teste tous les ports en parallèle en annonçant l'avancement.
fn scan(request: &Request, progress: &dyn Fn(ProgressUpdate)) -> Tally {
    let total = request.ports.len();
    let open: Mutex<Vec<(u16, String)>> = Mutex::new(Vec::new());
    let closed = AtomicUsize::new(0);
    let no_answer = AtomicUsize::new(0);

    progress(ProgressUpdate::new(0.0, tf!("0 port testé sur {total}", "0 ports tested out of {total}")));
    run_parallel(
        total,
        WORKERS,
        |index| {
            let port = request.ports[index];
            match check(SocketAddr::new(request.address, port), request.timeout) {
                Verdict::Open(banner) => open.lock().unwrap().push((port, banner)),
                Verdict::Closed => {
                    closed.fetch_add(1, Ordering::Relaxed);
                }
                Verdict::NoAnswer => {
                    no_answer.fetch_add(1, Ordering::Relaxed);
                }
            }
        },
        |done| {
            let count = open.lock().unwrap().len();
            progress(ProgressUpdate::new(
                done as f64 / total as f64,
                tf!("{done} ports testés sur {total} : {count} ouvert(s)", "{done} ports tested out of {total}: {count} open"),
            ));
        },
    );

    let mut open = open.into_inner().unwrap();
    open.sort_by_key(|(port, _)| *port);
    Tally { open, closed: closed.into_inner(), no_answer: no_answer.into_inner() }
}

/// Tableau des ports ouverts avec leur risque, et de quoi résumer : combien demandent attention, combien annoncent une version à problème.
struct Findings {
    grid: Grid,
    risky: usize,
    outdated: usize,
}

fn findings(open: &[(u16, String)]) -> Findings {
    let mut grid = Grid::new(&[tr("Port", "Port"), tr("Service", "Service"), tr("Aperçu", "Preview"), tr("Risque", "Risk"), tr("Conseil", "Advice")]);
    let (mut risky, mut outdated) = (0, 0);
    for (port, banner) in open {
        let (level, advice) = risk(*port).unwrap_or(("—", ""));
        let alert = versions::parse_banner(banner).and_then(|p| versions::check(&p));
        let (level, advice) = merge_risk(level, advice, alert.as_ref());
        if alert.is_some() {
            outdated += 1;
        }
        if matches!(level, "Élevé" | "Moyen") {
            risky += 1;
        }
        grid.push(vec![
            format!("{port}/tcp"),
            service_name(*port).to_string(),
            describe_banner(banner),
            if level == "—" { level.to_string() } else { super::services::level_label(level).to_string() },
            advice,
        ]);
    }
    Findings { grid, risky, outdated }
}

/// Remarques affichées sous le tableau (séparées par une ligne vide), selon ce qui a été trouvé.
fn notes(findings: &Findings, no_answer: usize) -> Vec<String> {
    let mut notes = Vec::new();
    if findings.risky > 0 {
        notes.push(tf!(
            "{} port(s) ouvert(s) méritent attention (risque moyen ou élevé) : voir la colonne « Conseil ». Un service utile reste acceptable sur un réseau local fermé ; il ne doit pas être joignable depuis internet.", "{} open port(s) deserve attention (medium or high risk): see the “Advice” column. A useful service is acceptable on a closed local network; it must not be reachable from the internet.",
            findings.risky
        ));
    }
    if findings.outdated > 0 {
        notes.push(tf!(
            "{} service(s) annoncent une version connue pour une faille ou qui n'est plus maintenue. Une bannière ne montre pas les correctifs que votre distribution a pu rapporter : vérifiez la version réellement installée avant de conclure.", "{} service(s) announce a version known for a flaw or no longer maintained. A banner does not show the fixes your distribution may have backported: check the version actually installed before concluding.",
            findings.outdated
        ));
    }
    if no_answer > 0 {
        notes.push(tr("Les ports « sans réponse » sont probablement filtrés par un pare-feu : ils ne sont pas forcément fermés.", "Ports with “no answer” are probably filtered by a firewall: they are not necessarily closed.").to_string());
    }
    notes
}

/// Rang d'un niveau de risque, pour garder le plus élevé quand le port et la version en annoncent un chacun.
fn rank(level: &str) -> u8 {
    match level {
        "Élevé" => 3,
        "Moyen" => 2,
        "Faible" => 1,
        _ => 0,
    }
}

/// Réunit le risque lié au port et l'avertissement lié à la version : niveau le plus haut, conseils mis bout à bout.
fn merge_risk(level: &'static str, advice: &str, alert: Option<&versions::Alert>) -> (&'static str, String) {
    match alert {
        None => (level, advice.to_string()),
        Some(alert) => {
            let kept = if rank(alert.level) > rank(level) { alert.level } else { level };
            let version = tf!("Version : {}", "Version: {}", alert.text);
            let text = if advice.is_empty() { version } else { format!("{advice}. {version}") };
            (kept, text)
        }
    }
}

/// Traduit une bannière brute en « logiciel version » quand on la reconnaît.
pub fn describe_banner(banner: &str) -> String {
    if let Some(rest) = banner.strip_prefix("SSH-") {
        // SSH-2.0-OpenSSH_8.9p1 Ubuntu-3 → OpenSSH 8.9p1 (protocole 2.0)
        let mut parts = rest.splitn(2, '-');
        let protocol = parts.next().unwrap_or("");
        if let Some(software) = parts.next() {
            let software = software.split_whitespace().next().unwrap_or(software).replace('_', " ");
            return format!("{software} (SSH {protocol})");
        }
    }
    if let Some(server) = banner.strip_prefix("Server: ") {
        return server.to_string();
    }
    if banner.starts_with("220") && banner.to_lowercase().contains("ftp") {
        return tf!("Serveur FTP : {}", "FTP server: {}", banner.trim_start_matches("220").trim_start_matches([' ', '-']));
    }
    banner.to_string()
}

/// Ports web : on y envoie une requête HEAD pour lire l'en-tête `Server`.
const WEB_PORTS: [u16; 6] = [80, 3000, 5000, 8000, 8080, 8888];

/// Cherche la ligne `Server:` dans la réponse à une requête HEAD.
pub fn server_header(response: &str) -> Option<String> {
    response
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("server").then(|| format!("Server: {}", value.trim()))
        })
        .map(|s| s.chars().filter(|c| !c.is_control()).take(60).collect())
}

/// Teste un port : ouvert (avec la bannière du service si elle existe), fermé (connexion refusée) ou sans réponse (filtré).
fn check(address: SocketAddr, timeout: Duration) -> Verdict {
    let started = Instant::now();
    match TcpStream::connect_timeout(&address, timeout) {
        Ok(mut stream) => {
            let mut banner = read_banner(&mut stream, banner_wait(started.elapsed()));
            if banner.is_empty() && WEB_PORTS.contains(&address.port()) {
                banner = web_banner(stream);
            }
            Verdict::Open(banner)
        }
        Err(error) if error.kind() == ErrorKind::ConnectionRefused => Verdict::Closed,
        Err(_) => Verdict::NoAnswer,
    }
}

/// Bannière d'un service web : envoie une requête `HEAD` et lit la première ligne et l'en-tête `Server`.
fn web_banner(mut stream: TcpStream) -> String {
    use std::io::Write;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(400)));
    if stream.write_all(b"HEAD / HTTP/1.0\r\nUser-Agent: Multitool\r\n\r\n").is_err() {
        return String::new();
    }
    let mut buffer = [0u8; 1024];
    let read = stream.read(&mut buffer).unwrap_or(0);
    let text = String::from_utf8_lossy(&buffer[..read]);
    server_header(&text).unwrap_or_else(|| text.lines().next().unwrap_or("").chars().take(40).collect())
}

/// Temps laissé au service pour annoncer sa bannière : trois fois le temps de connexion (un serveur lointain met plus longtemps
/// à répondre), entre 300 ms et 1 s. Un plancher trop court faisait manquer des bannières quand la machine est chargée.
fn banner_wait(connect_time: Duration) -> Duration {
    (connect_time * 3).clamp(Duration::from_millis(300), Duration::from_secs(1))
}

/// Première ligne annoncée spontanément par le service (SSH, FTP, SMTP…), le cas échéant.
fn read_banner(stream: &mut TcpStream, wait: Duration) -> String {
    let _ = stream.set_read_timeout(Some(wait));
    let mut buffer = [0u8; 128];
    let Ok(read) = stream.read(&mut buffer) else {
        return String::new();
    };
    let text: String = String::from_utf8_lossy(&buffer[..read])
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect();
    text.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    /// Serveur local qui annonce une bannière, comme un serveur SSH.
    fn spawn_server(banner: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.write_all(banner.as_bytes());
            }
        });
        port
    }

    /// Sous Windows, un port fermé met jusqu'à ~2 s à refuser la connexion (le système réessaie le SYN) :
    /// avec un délai plus court il serait compté « sans réponse » et non « fermé ».
    fn closed_port_timeout() -> u64 {
        if cfg!(windows) {
            4000
        } else {
            500
        }
    }

    fn unused_port() -> u16 {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn finds_the_open_port_and_its_banner_and_counts_the_closed_one() {
        let open = spawn_server("SSH-2.0-TestServer\r\nsuite ignorée\r\n");
        let closed = unused_port();
        let input = Input::new()
            .with("host", "127.0.0.1")
            .with("ports", format!("{open},{closed}"))
            .with("timeout", closed_port_timeout());
        let output = NetworkScannerless::run(&input);
        let value = |label: &str| {
            output
                .table
                .iter()
                .find(|e| e.label == label)
                .unwrap()
                .value
                .clone()
        };
        assert_eq!(value("Ports testés"), "2");
        assert_eq!(value("Ports ouverts"), "1");
        assert_eq!(value("Ports fermés"), "1");
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows[0][0], format!("{open}/tcp"));
        assert_eq!(grid.rows[0][2], "TestServer (SSH 2.0)");
    }

    #[test]
    fn banners_are_translated_and_server_headers_read() {
        assert_eq!(describe_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"), "OpenSSH 8.9p1 (SSH 2.0)");
        assert_eq!(describe_banner("Server: nginx/1.24"), "nginx/1.24");
        assert!(describe_banner("220 ProFTPD ready").starts_with("Serveur FTP"));
        assert_eq!(describe_banner("autre"), "autre");
        assert_eq!(
            server_header("HTTP/1.0 200 OK\r\nserver: Apache/2.4\r\nX: y\r\n").as_deref(),
            Some("Server: Apache/2.4")
        );
        assert_eq!(server_header("HTTP/1.0 404\r\n"), None);
    }

    #[test]
    fn the_banner_wait_follows_the_connection_time_within_limits() {
        assert_eq!(banner_wait(Duration::from_millis(1)), Duration::from_millis(300));
        assert_eq!(banner_wait(Duration::from_millis(200)), Duration::from_millis(600));
        assert_eq!(banner_wait(Duration::from_secs(2)), Duration::from_secs(1));
    }

    #[test]
    fn profiles_and_risk_columns_work() {
        assert!(parse_ports("web").unwrap().contains(&8080));
        let mixed = parse_ports("web, 22").unwrap();
        assert!(mixed.contains(&22) && mixed.contains(&443));
        let open = spawn_server("SSH-2.0-OpenSSH_9.9\r\n");
        let output = NetworkScannerless::run(&Input::new().with("host", "127.0.0.1").with("ports", open.to_string()));
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows[0][2], "OpenSSH 9.9 (SSH 2.0)");
        assert_eq!(grid.rows[0][3], "—");
        assert!(!grid.rows[0][4].contains("Version"));
    }

    #[test]
    fn a_vulnerable_version_raises_the_risk_and_adds_advice() {
        let open = spawn_server("220 (vsFTPd 2.3.4)\r\n");
        let output = NetworkScannerless::run(&Input::new().with("host", "127.0.0.1").with("ports", open.to_string()));
        let grid = output.grid.as_ref().unwrap();
        assert_eq!(grid.rows[0][3], "Élevé");
        assert!(grid.rows[0][4].contains("Version : vsftpd 2.3.4") && grid.rows[0][4].contains("CVE-2011-2523"));
        assert!(output.text.contains("1 service(s) annoncent une version connue"), "{}", output.text);
    }

    #[test]
    fn the_english_report_translates_risks_advice_and_remarks() {
        use multitool_core::i18n::{with_lang, Lang};
        let open = vec![(23u16, String::new()), (21u16, "220 (vsFTPd 2.3.4)\r\n".to_string())];
        with_lang(Lang::En, || {
            let found = findings(&open);
            assert_eq!(found.grid.rows[0][3], "High");
            assert!(found.grid.rows[0][4].contains("Telnet is not encrypted"), "{:?}", found.grid.rows[0]);
            assert!(found.grid.rows[1][4].contains("Version: vsftpd 2.3.4") && found.grid.rows[1][4].contains("backdoor"));
            let all = notes(&found, 4);
            assert!(all[0].starts_with("2 open port(s) deserve attention"), "{all:?}");
            assert!(all[2].starts_with("Ports with “no answer”"));
            assert_eq!(found.grid.columns[3], "Risk");
            assert!(parse_ports_error_is_english());
        });
    }

    fn parse_ports_error_is_english() -> bool {
        super::super::targets::parse_ports("80-20").unwrap_err().to_string().contains("ends before it starts")
    }

    #[test]
    fn every_remark_is_kept_when_several_apply() {
        // Un port à risque (Telnet), un service d'une version connue pour une faille (vsFTPd 2.3.4) et des ports sans réponse :
        // les trois remarques doivent figurer, l'une après l'autre (elles s'écrasaient auparavant).
        let open = vec![(23u16, String::new()), (21u16, "220 (vsFTPd 2.3.4)\r\n".to_string())];
        let found = findings(&open);
        assert_eq!((found.risky, found.outdated), (2, 1));
        assert_eq!(found.grid.rows.len(), 2);
        let all = notes(&found, 4);
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].starts_with("2 port(s) ouvert(s) méritent attention"));
        assert!(all[1].starts_with("1 service(s) annoncent une version connue"));
        assert!(all[2].starts_with("Les ports « sans réponse »"));
        // Rien à signaler : aucune remarque.
        let calm = findings(&[(443u16, String::new())]);
        assert!(notes(&calm, 0).is_empty());
        assert_eq!((calm.risky, calm.outdated), (0, 0));
    }

    #[test]
    fn the_port_risk_and_the_version_alert_are_merged_by_highest_level() {
        let alert = versions::Alert { level: "Moyen", text: "x".into() };
        assert_eq!(merge_risk("Faible", "SSH : clés", Some(&alert)), ("Moyen", "SSH : clés. Version : x".to_string()));
        assert_eq!(merge_risk("Élevé", "Telnet", Some(&alert)).0, "Élevé", "le niveau du port reste s'il est plus haut");
        assert_eq!(merge_risk("—", "", Some(&alert)), ("Moyen", "Version : x".to_string()));
        assert_eq!(merge_risk("Faible", "SSH", None), ("Faible", "SSH".to_string()));
    }

    #[test]
    fn the_result_offers_an_nmap_xml_file() {
        let open = spawn_server("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4\r\n");
        let output = NetworkScannerless::run(&Input::new().with("host", "127.0.0.1").with("ports", open.to_string()));
        let file = output.download.expect("un fichier à enregistrer");
        assert_eq!((file.extension.as_str(), file.label.as_str()), ("xml", "Exporter en XML Nmap"));
        assert!(file.content.contains("<nmaprun scanner=\"multitool\""));
        assert!(file.content.contains(&format!("<port protocol=\"tcp\" portid=\"{open}\">")));
        assert!(file.content.contains("product=\"OpenSSH\" version=\"8.2p1\""));
        assert!(file.content.contains("<address addr=\"127.0.0.1\" addrtype=\"ipv4\"/>"));
    }

    #[test]
    fn open_ports_are_sorted() {
        let a = spawn_server("");
        let b = spawn_server("");
        let (low, high) = (a.min(b), a.max(b));
        let input = Input::new()
            .with("host", "127.0.0.1")
            .with("ports", format!("{high},{low}"));
        let grid = NetworkScannerless::run(&input).grid.unwrap();
        assert_eq!(grid.rows[0][0], format!("{low}/tcp"));
        assert_eq!(grid.rows[1][0], format!("{high}/tcp"));
    }

    #[test]
    fn a_closed_range_reports_no_open_port() {
        let closed = unused_port();
        let input = Input::new()
            .with("host", "localhost")
            .with("ports", closed.to_string())
            .with("timeout", closed_port_timeout());
        let output = NetworkScannerless::run(&input);
        assert!(output.grid.is_none());
        assert!(output.text.contains("Aucun port ouvert"));
    }

    #[test]
    fn a_full_scan_of_the_whole_port_range_works_and_reports_progress() {
        let open = spawn_server("");
        let last = Mutex::new(None);
        let input = Input::new()
            .with("host", "127.0.0.1")
            .with("ports", "tous")
            .with("timeout", 500);
        let output = PortScanner
            .run_with_progress(&input, &|update| *last.lock().unwrap() = update.fraction)
            .unwrap();
        assert_eq!(*last.lock().unwrap(), Some(1.0));
        assert_eq!(output.table[1].value, "65535");
        let grid = output.grid.unwrap();
        assert!(grid.rows.iter().any(|row| row[0] == format!("{open}/tcp")));
    }

    #[test]
    fn invalid_input_is_refused_with_a_clear_message() {
        let run = |input: Input| PortScanner.run(&input).unwrap_err().to_string();
        assert!(run(Input::new()).contains("Indiquez"));
        assert!(run(Input::new().with("host", "introuvable.invalid")).contains("ni une adresse IP"));
        assert!(run(Input::new().with("host", "127.0.0.1").with("ports", "abc")).contains("Port invalide"));
        assert!(run(Input::new().with("host", "8.8.8.8").with("ports", "53")).contains("autorisation"));
    }

    struct NetworkScannerless;
    impl NetworkScannerless {
        fn run(input: &Input) -> Output {
            PortScanner.run(input).unwrap()
        }
    }
}
