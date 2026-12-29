//! « Port ouvert depuis Internet » : demande à un serveur situé sur Internet (portchecker.io, sans clé ni compte) d'essayer de se
//! connecter à des ports TCP de cette connexion, puis rapproche la réponse des programmes qui écoutent ici.
//!
//! Ce que l'outil apporte par rapport à « Ports en écoute » : cet outil-là dit ce qui écoute sur la machine, celui-ci dit ce que voit
//! un inconnu depuis l'extérieur (la box et le pare-feu comptent). Un port « en écoute » et « fermé depuis Internet » est protégé ;
//! un port « ouvert depuis Internet » alors que rien n'écoute ici trahit une redirection de port de la box vers une autre machine.
//!
//! Confidentialité : le service reçoit l'adresse publique testée et la liste des ports, rien d'autre (aucun nom de programme).
//! Le test est limité à 20 ports par essai et ne vise qu'une adresse publique (jamais une adresse privée ni locale).

use std::net::IpAddr;
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::{json, Value};

use super::ip_geolocation::is_public;
use super::listening_ports::{self, Socket};
use super::network_tools::{services, targets};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(InternetPortCheck));
}

pub struct InternetPortCheck;

/// Service interrogé (POST JSON `{"host": …, "ports": […]}`) ; `MULTITOOL_PORTCHECK_URL` le remplace (essais sur un faux service).
const SERVICE: &str = "https://portchecker.io/api/v1/query";
/// Service qui donne l'adresse publique ; `MULTITOOL_PUBLIC_IP_URL` le remplace.
const IP_SERVICE: &str = "https://api.ipify.org";
/// Nombre maximal de ports par essai (le service est gratuit : on ne le martèle pas).
pub const MAX_PORTS: usize = 20;

impl Utility for InternetPortCheck {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "internet_port_check",
            tr("Port ouvert depuis Internet", "Port open from the Internet"),
            tr("Vérifie, depuis un serveur sur Internet, quels ports de votre connexion sont joignables, et les rapproche des programmes qui écoutent sur cette machine.", "Checks, from a server on the Internet, which ports of your connection can be reached, and matches them with the programs listening on this machine."),
            "Réseau",
        )
        .order(112)
    }

    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("host", tr("Adresse à tester", "Address to test")).placeholder(tr("Vide : l'adresse publique de cette connexion", "Empty: the public address of this connection")).optional(),
            Field::text("ports", tr("Ports à tester", "Ports to test")).placeholder(tr("ex. 22, 80, 443 ou 8000-8010 (20 au plus)", "e.g. 22, 80, 443 or 8000-8010 (20 at most)")).optional(),
            Field::checkbox("listening", tr("Ajouter les ports en écoute sur cette machine (pour l'adresse de cette connexion seulement)", "Add the ports listening on this machine (for this connection's address only)"))
                .default_value(json!(true)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let host_text = input.string("host");
        let own = host_text.trim().is_empty();
        let ports_text = input.string("ports");
        let wanted = if ports_text.trim().is_empty() { Vec::new() } else { targets::parse_ports(&ports_text)? };
        if wanted.len() > MAX_PORTS {
            return Err(UtilityError::InvalidInput(tf!(
                "{} ports demandés : un essai en accepte {MAX_PORTS} au plus. Gardez les plus importants (22, 80, 443, 3389…).", "{} ports requested: one run accepts {MAX_PORTS} at most. Keep the most important ones (22, 80, 443, 3389…).",
                wanted.len()
            )));
        }
        // Les programmes à l'écoute ne concernent que l'adresse de CETTE connexion : ils servent toujours au rapprochement, et la case
        // « tester aussi les ports en écoute » décide seulement de les AJOUTER à la liste des ports testés.
        let add_listening = own && input.bool("listening");
        let (sockets, sockets_error) = if own {
            match listening_ports::read_sockets() {
                Ok(list) => (Some(list), None),
                Err(message) => (None, Some(message)),
            }
        } else {
            (None, None)
        };
        let plan = plan_ports(&wanted, if add_listening { sockets.as_deref().unwrap_or(&[]) } else { &[] });
        if plan.ports.is_empty() {
            return Err(UtilityError::InvalidInput(if add_listening && sockets.is_some() {
                tr("Aucun port n'écoute sur le réseau : indiquez les ports à tester (ex. 22, 80, 443), par exemple pour vérifier une redirection de la box.", "No port is listening on the network: enter the ports to test (e.g. 22, 80, 443), for example to check a router port forward.").into()
            } else {
                tr("Indiquez les ports à tester (ex. 22, 80, 443 ou 8000-8010).", "Enter the ports to test (e.g. 22, 80, 443 or 8000-8010).").into()
            }));
        }
        let target = if own {
            let ip = public_address().map_err(UtilityError::Failed)?;
            if !is_public(ip) {
                return Err(UtilityError::Failed(tf!("L'adresse publique relevée ({ip}) n'est pas une adresse d'Internet : le test est impossible.", "The public address found ({ip}) is not an Internet address: the test is impossible.")));
            }
            ip.to_string()
        } else {
            check_host(&host_text).map_err(UtilityError::InvalidInput)?
        };
        let url = std::env::var("MULTITOOL_PORTCHECK_URL").unwrap_or_else(|_| SERVICE.to_string());
        let answers = query(&url, &target, &plan.ports).map_err(UtilityError::Failed)?;
        let context = Context { target, own, service: service_host(&url), sockets, sockets_error };
        Ok(report(&context, &plan, &answers))
    }
}

/// Ports qui seront testés : ceux de l'utilisateur d'abord, puis ceux qui écoutent sur le réseau (les plus risqués d'abord).
#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub ports: Vec<u16>,
    /// Ports en écoute laissés de côté faute de place (limite de {MAX_PORTS}).
    pub skipped: usize,
}

/// Ports TCP qui écoutent ailleurs que sur la boucle locale, sans doublon.
fn exposed_tcp_ports(sockets: &[Socket]) -> Vec<u16> {
    let mut ports: Vec<u16> = sockets
        .iter()
        .filter(|s| s.proto == "TCP" && s.state == "En écoute" && !s.local.is_loopback())
        .map(|s| s.port)
        .collect();
    ports.sort_by_key(|p| (risk_rank(*p), *p));
    ports.dedup();
    ports
}

/// 0 = risque élevé … 3 = pas de risque connu (pour tester d'abord ce qui compte).
fn risk_rank(port: u16) -> u8 {
    match services::risk(port) {
        Some(("Élevé", _)) => 0,
        Some(("Moyen", _)) => 1,
        Some(_) => 2,
        None => 3,
    }
}

pub fn plan_ports(wanted: &[u16], sockets: &[Socket]) -> Plan {
    let mut ports: Vec<u16> = Vec::new();
    for port in wanted {
        if !ports.contains(port) {
            ports.push(*port);
        }
    }
    let mut skipped = 0;
    for port in exposed_tcp_ports(sockets) {
        if ports.contains(&port) {
            continue;
        }
        if ports.len() < MAX_PORTS {
            ports.push(port);
        } else {
            skipped += 1;
        }
    }
    Plan { ports, skipped }
}

// ---------- adresse à tester ----------

/// Adresse ou nom à tester, vérifié : une adresse d'Internet, ou un nom de domaine plausible (jamais un nom local).
pub fn check_host(text: &str) -> Result<String, String> {
    let host = text.trim().trim_end_matches('.').to_lowercase();
    let bare = host.trim_matches(['[', ']']);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return if is_public(ip) {
            Ok(ip.to_string())
        } else {
            Err(tf!(
                "« {bare} » est une adresse privée, locale ou réservée : le service, sur Internet, ne peut pas l'atteindre. Pour tester une machine de votre réseau, utilisez « Scanner de ports ».", "“{bare}” is a private, local or reserved address: the service, on the Internet, cannot reach it. To test a machine on your network, use “Port scanner”."
            ))
        };
    }
    let local_suffix = ["local", "lan", "home", "internal", "localdomain", "intranet", "box"].iter().any(|s| host.ends_with(&format!(".{s}")));
    let labels_ok = host
        .split('.')
        .all(|label| !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-') && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
    if host.len() > 253 || !host.contains('.') || !labels_ok || local_suffix {
        return Err(tf!(
            "« {} » n'est pas une adresse publique ni un nom de domaine (ex. 8.8.8.8 ou exemple.fr). Laissez vide pour tester votre propre connexion.", "“{}” is neither a public address nor a domain name (e.g. 8.8.8.8 or example.com). Leave empty to test your own connection.",
            text.trim()
        ));
    }
    Ok(host)
}

/// Adresse publique de cette connexion, demandée à un service externe.
fn public_address() -> Result<IpAddr, String> {
    let url = std::env::var("MULTITOOL_PUBLIC_IP_URL").unwrap_or_else(|_| IP_SERVICE.to_string());
    let agent = agent(Duration::from_secs(8));
    let mut response = agent.get(&url).call().map_err(|_| tr("Adresse publique introuvable : pas d'accès à internet ?", "Public address not found: no internet access?").to_string())?;
    let text = response.body_mut().read_to_string().map_err(|_| tr("Réponse illisible du service d'adresse publique.", "Unreadable reply from the public address service.").to_string())?;
    text.trim().parse::<IpAddr>().map_err(|_| tr("Le service d'adresse publique a répondu autre chose qu'une adresse.", "The public address service answered something other than an address.").to_string())
}

fn agent(timeout: Duration) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .user_agent(tr("Multitool (port ouvert depuis Internet)", "Multitool (port open from the Internet)"))
        .http_status_as_error(false)
        .timeout_global(Some(timeout))
        .build();
    ureq::Agent::new_with_config(config)
}

/// Nom de machine du service (pour l'afficher) : « https://portchecker.io/api/v1/query » → « portchecker.io ».
fn service_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?', '#']).next().unwrap_or(rest).to_string()
}

// ---------- le service ----------

/// Résultat du service pour chaque port : `Some(true)` joignable, `Some(false)` fermé ou filtré, `None` pas de réponse.
pub type Answers = Vec<(u16, Option<bool>)>;

/// Interroge le service pour `ports` de `host` ; renvoie une réponse par port demandé.
pub fn query(url: &str, host: &str, ports: &[u16]) -> Result<Answers, String> {
    let body = json!({ "host": host, "ports": ports }).to_string();
    let mut response = agent(Duration::from_secs(45))
        .post(url)
        .header("Content-Type", "application/json")
        .send(body)
        .map_err(|e| match e {
            ureq::Error::HostNotFound => tr("Service de test introuvable (pas de connexion internet ?).", "Test service not found (no internet connection?).").to_string(),
            ureq::Error::Timeout(_) => tr("Le service de test ne répond pas (délai dépassé) : réessayez dans un moment.", "The test service is not responding (timed out): try again in a moment.").to_string(),
            other => tf!("Requête impossible : {other}", "Request impossible: {other}"),
        })?;
    let status = response.status().as_u16();
    let text = response.body_mut().read_to_string().unwrap_or_default();
    if status == 429 {
        return Err(tr("Trop de demandes au service de test : réessayez dans quelques minutes.", "Too many requests to the test service: try again in a few minutes.").into());
    }
    if status != 200 {
        let detail = parse_error(&text).map(|m| tf!(" : {m}", ": {m}")).unwrap_or_default();
        return Err(tf!("Le service de test a répondu par une erreur (code {status}){detail}.", "The test service answered with an error (code {status}){detail}."));
    }
    let found = parse_response(&text)?;
    Ok(ports.iter().map(|port| (*port, found.iter().find(|(p, _)| p == port).map(|(_, open)| *open))).collect())
}

/// Message d'erreur d'une réponse du service (`{"error": true, "msg": "…"}`), s'il y en a un.
fn parse_error(body: &str) -> Option<String> {
    let value: Value = serde_json::from_str(body).ok()?;
    value["msg"].as_str().or_else(|| value["detail"].as_str()).map(|m| m.trim().trim_end_matches('.').to_string()).filter(|m| !m.is_empty())
}

/// Lit la réponse du service : `{"error": false, "check": [{"port": 443, "status": true}], …}`.
pub fn parse_response(body: &str) -> Result<Vec<(u16, bool)>, String> {
    let value: Value = serde_json::from_str(body).map_err(|_| tr("Réponse inattendue du service de test (ce n'est pas du JSON).", "Unexpected reply from the test service (it is not JSON).").to_string())?;
    if value["error"].as_bool() == Some(true) {
        let message = value["msg"].as_str().map(str::trim).filter(|m| !m.is_empty()).unwrap_or(tr("sans détail", "no detail"));
        return Err(tf!("Le service de test a refusé la demande : {}.", "The test service refused the request: {}.", message.trim_end_matches('.')));
    }
    let checks = value["check"].as_array().ok_or_else(|| tr("Réponse inattendue du service de test (pas de résultat par port).", "Unexpected reply from the test service (no per-port result).").to_string())?;
    let mut out = Vec::new();
    for check in checks {
        let Some(port) = check["port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0) else { continue };
        let open = match &check["status"] {
            Value::Bool(b) => *b,
            Value::String(s) => matches!(s.to_lowercase().as_str(), "true" | "open" | "ouvert"),
            _ => false,
        };
        out.push((port, open));
    }
    if out.is_empty() {
        return Err(tr("Réponse inattendue du service de test (aucun port dans la réponse).", "Unexpected reply from the test service (no port in the reply).").into());
    }
    Ok(out)
}

// ---------- présentation ----------

struct Context {
    target: String,
    /// Adresse de cette connexion (les programmes en écoute sont rapprochés) ou adresse donnée par l'utilisateur.
    own: bool,
    service: String,
    sockets: Option<Vec<Socket>>,
    sockets_error: Option<String>,
}

/// Ce qui écoute sur ce port ici.
#[derive(Debug, PartialEq, Eq)]
enum Listener {
    /// Écoute sur le réseau (toutes les interfaces ou une seule) : programme (ou « — ») et PID.
    Network { process: String, all: bool },
    /// N'écoute que sur la boucle locale.
    LocalOnly { process: String },
    Nothing,
}

fn listener_for(sockets: &[Socket], port: u16) -> Listener {
    let mut local_only = None;
    for s in sockets.iter().filter(|s| s.proto == "TCP" && s.state == "En écoute" && s.port == port) {
        let process = if s.process.is_empty() { tr("— (non lisible)", "— (unreadable)").to_string() } else { s.process.clone() };
        if !s.local.is_loopback() {
            return Listener::Network { process, all: s.local.is_unspecified() };
        }
        local_only = Some(process);
    }
    match local_only {
        Some(process) => Listener::LocalOnly { process },
        None => Listener::Nothing,
    }
}

/// Phrase d'avis sur un port (ouvert ou non) d'après ce qui écoute ici.
fn verdict(port: u16, open: Option<bool>, listener: Option<&Listener>) -> String {
    let risk = services::risk(port).map(|(level, advice)| (services::level_label(level).to_lowercase(), advice));
    match (open, listener) {
        (None, _) => tr("Pas de réponse du service pour ce port : relancez le test.", "No reply from the service for this port: run the test again.").into(),
        (Some(true), Some(Listener::Network { .. })) | (Some(true), None) => {
            let exposed = if listener.is_some() { tr("Exposé à Internet", "Exposed to the Internet") } else { tr("Joignable depuis Internet", "Reachable from the Internet") };
            match risk {
                Some((level, advice)) => tf!("{exposed} (risque {level}) : {advice}", "{exposed} ({level} risk): {advice}"),
                None => tf!("{exposed} : n'importe qui peut s'y connecter, vérifiez que c'est voulu.", "{exposed}: anyone can connect to it, check that this is intended."),
            }
        }
        (Some(true), Some(_)) => {
            tr("Ouvert alors que rien n'écoute sur le réseau ici : une redirection de port de la box mène vers une autre machine, ou un autre appareil répond à sa place.", "Open while nothing is listening on the network here: a router port forward leads to another machine, or another device answers in its place.").into()
        }
        (Some(false), Some(Listener::Network { .. })) => {
            tr("Protégé : un programme écoute ici, mais Internet n'y accède pas (box, pare-feu ou opérateur).", "Protected: a program is listening here, but the Internet cannot reach it (router, firewall or provider).").into()
        }
        (Some(false), Some(Listener::LocalOnly { .. })) => tr("Fermé : le programme n'écoute qu'en local.", "Closed: the program only listens locally.").into(),
        (Some(false), Some(Listener::Nothing)) => tr("Fermé : rien n'écoute sur ce port.", "Closed: nothing is listening on this port.").into(),
        (Some(false), None) => tr("Fermé ou filtré (un pare-feu qui ignore la demande ressemble à un port fermé).", "Closed or filtered (a firewall that ignores the request looks like a closed port).").into(),
    }
}

fn port_label(port: u16) -> String {
    match services::service_name(port) {
        "" => port.to_string(),
        name => format!("{port} {name}"),
    }
}

fn report(context: &Context, plan: &Plan, answers: &Answers) -> Output {
    let crossed = context.sockets.as_deref();
    let mut rows: Vec<(u16, Option<bool>, Option<Listener>)> =
        answers.iter().map(|(port, open)| (*port, *open, crossed.map(|s| listener_for(s, *port)))).collect();
    // Les ports joignables d'abord, puis ceux sans réponse, puis les fermés.
    rows.sort_by_key(|(port, open, _)| (match open { Some(true) => 0, None => 1, Some(false) => 2 }, *port));
    let mut grid = Grid::new(&[tr("Port", "Port"), tr("Service", "Service"), tr("Depuis Internet", "From the Internet"), tr("Sur cette machine", "On this machine"), tr("Programme", "Program"), tr("Avis", "Verdict")]);
    let (mut open_list, mut closed, mut unanswered, mut dangerous) = (Vec::new(), 0, 0, 0);
    for (port, open, listener) in &rows {
        match open {
            Some(true) => {
                open_list.push(port_label(*port));
                if services::risk(*port).is_some_and(|(level, _)| level == "Élevé") {
                    dangerous += 1;
                }
            }
            Some(false) => closed += 1,
            None => unanswered += 1,
        }
        let (here, program) = match listener {
            Some(Listener::Network { process, all }) => (if *all { tr("Écoute sur toutes les interfaces", "Listening on all interfaces") } else { tr("Écoute sur une interface", "Listening on one interface") }.to_string(), process.clone()),
            Some(Listener::LocalOnly { process }) => (tr("Écoute en local seulement", "Listening locally only").into(), process.clone()),
            Some(Listener::Nothing) => (tr("Rien n'écoute", "Nothing is listening").into(), "—".into()),
            None => ("—".into(), "—".into()),
        };
        grid.push(vec![
            port.to_string(),
            match services::service_name(*port) { "" => "—".into(), name => name.into() },
            match open {
                Some(true) => tr("OUVERT", "OPEN").into(),
                Some(false) => tr("fermé ou filtré", "closed or filtered").into(),
                None => tr("pas de réponse", "no reply").into(),
            },
            here,
            program,
            verdict(*port, *open, listener.as_ref()),
        ]);
    }
    let mut table = vec![
        (tr("Adresse testée", "Address tested").to_string(), if context.own { tf!("{} (adresse publique de cette connexion)", "{} (public address of this connection)", context.target) } else { context.target.clone() }),
        (tr("Ports testés", "Ports tested").into(), answers.len().to_string()),
        (tr("Joignables depuis Internet", "Reachable from the Internet").into(), if open_list.is_empty() { tr("aucun", "none").into() } else { format!("{} ({})", open_list.len(), open_list.join(", ")) }),
        (tr("Fermés ou filtrés", "Closed or filtered").into(), closed.to_string()),
    ];
    if unanswered > 0 {
        table.push((tr("Sans réponse", "No reply").into(), unanswered.to_string()));
    }
    table.push((tr("Service interrogé", "Service queried").into(), context.service.clone()));

    let mut notes = Vec::new();
    if !open_list.is_empty() {
        notes.push(if dangerous > 0 {
            tr("ATTENTION : un service sensible (bureau à distance, VNC, base de données, Telnet…) est joignable depuis Internet. Fermez-le tout de suite, ou placez-le derrière un VPN : ces ports sont attaqués en permanence.", "WARNING: a sensitive service (remote desktop, VNC, database, Telnet…) is reachable from the Internet. Close it right away, or put it behind a VPN: these ports are attacked constantly.").to_string()
        } else {
            tr("Un port ouvert n'est pas forcément un problème (un serveur web voulu, par exemple) : il l'est quand vous ne saviez pas qu'il était joignable. Pour le fermer : arrêtez le service, supprimez la redirection de port de la box ou ajoutez une règle de pare-feu.", "An open port is not necessarily a problem (a web server you set up, for example): it becomes one when you did not know it was reachable. To close it: stop the service, remove the router's port forward or add a firewall rule.").to_string()
        });
    } else if context.own {
        notes.push(tr("Aucun des ports testés n'est joignable depuis Internet : c'est le résultat attendu pour une connexion normale. Si vous espériez un serveur joignable (jeu, NAS, caméra…), vérifiez la redirection de port de la box, le pare-feu de la machine et que votre opérateur ne partage pas une adresse entre plusieurs abonnés (CGNAT : l'adresse publique vue ici diffère alors de celle de la box).", "None of the tested ports can be reached from the Internet: this is the expected result for a normal connection. If you were hoping for a reachable server (game, NAS, camera…), check the router's port forward, the machine's firewall and that your provider does not share one address between several subscribers (CGNAT: the public address seen here then differs from the router's).").to_string());
    }
    if plan.skipped > 0 {
        notes.push(if plan.skipped > 1 {
            tf!(
                "{} ports en écoute n'ont pas été testés (limite de {MAX_PORTS} par essai) : indiquez-les dans « Ports à tester ».",
                "{} listening ports were not tested (limit of {MAX_PORTS} per run): add them in “Ports to test”.",
                plan.skipped
            )
        } else {
            tf!(
                "{} port en écoute n'a pas été testé (limite de {MAX_PORTS} par essai) : indiquez-le dans « Ports à tester ».",
                "{} listening port was not tested (limit of {MAX_PORTS} per run): add it in “Ports to test”.",
                plan.skipped
            )
        });
    }
    if let Some(message) = &context.sockets_error {
        notes.push(tf!("Les ports en écoute de cette machine n'ont pas pu être lus ({message}) : le test a eu lieu sans les rapprocher.", "The listening ports of this machine could not be read ({message}): the test was done without matching them."));
    }
    if !context.own {
        notes.push(tr("Les programmes en écoute de cette machine ne sont pas rapprochés : l'adresse testée n'est pas celle de cette connexion.", "The listening programs of this machine are not matched: the address tested is not the one of this connection.").into());
    }
    notes.push(tf!(
        "Seul TCP est testé (UDP ne peut pas l'être ainsi). Le test vient du service {} : il reçoit l'adresse testée et la liste des ports, rien d'autre. Un port qui répond à ce serveur répond à n'importe qui.", "Only TCP is tested (UDP cannot be tested this way). The test comes from the {} service: it receives the address tested and the list of ports, nothing else. A port that answers this server answers anyone.",
        context.service
    ));
    Output::table(table).with_grid(grid).with_text(notes.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn socket(port: u16, local: &str, process: &str) -> Socket {
        Socket { proto: "TCP", local: local.parse().unwrap(), port, remote: String::new(), state: "En écoute".into(), pid: Some(10), process: process.into() }
    }

    #[test]
    fn user_ports_come_first_then_exposed_listeners_riskiest_first() {
        let sockets = vec![
            socket(8080, "0.0.0.0", "web"),
            socket(3389, "0.0.0.0", "rdp"),
            socket(5432, "127.0.0.1", "postgres"),
            Socket { proto: "UDP", ..socket(5353, "0.0.0.0", "mdns") },
            Socket { state: "Établie".into(), ..socket(443, "10.0.0.2", "client") },
            socket(3389, "::", "rdp"),
            socket(9999, "192.168.1.5", "appli"),
        ];
        let plan = plan_ports(&[22, 80, 22], &sockets);
        // 3389 (risque élevé), 8080 (faible) puis 9999 (aucun) : boucle locale, UDP et connexions établies exclus, doublons retirés.
        assert_eq!(plan.ports, vec![22, 80, 3389, 8080, 9999]);
        assert_eq!(plan.skipped, 0);
        // Un port déjà demandé n'est pas ajouté deux fois.
        assert_eq!(plan_ports(&[3389], &sockets).ports, vec![3389, 8080, 9999]);
    }

    #[test]
    fn the_plan_is_capped_and_counts_what_it_leaves_out() {
        let wanted: Vec<u16> = (1000..1018).collect();
        let sockets: Vec<Socket> = (2000..2005).map(|p| socket(p, "0.0.0.0", "x")).collect();
        let plan = plan_ports(&wanted, &sockets);
        assert_eq!(plan.ports.len(), MAX_PORTS);
        assert_eq!(&plan.ports[..18], &wanted[..]);
        assert_eq!(plan.skipped, 3);
    }

    #[test]
    fn only_internet_addresses_are_accepted() {
        for bad in ["192.168.1.10", "10.0.0.1", "172.16.5.4", "127.0.0.1", "169.254.1.1", "100.64.0.9", "203.0.113.7", "198.51.100.1", "192.0.2.5", "0.0.0.0", "255.255.255.255", "224.0.0.1", "::1", "fe80::1", "fd12:3456::1", "2001:db8::1", "::ffff:192.168.0.1", "localhost", "nas.local", "monnas", "box.home", "http://exemple.fr", "a b.fr", "-x.fr", "exemple..fr"] {
            assert!(check_host(bad).is_err(), "{bad} devrait être refusé");
        }
        assert_eq!(check_host(" 8.8.8.8 ").unwrap(), "8.8.8.8");
        assert_eq!(check_host("[2606:4700:4700::1111]").unwrap(), "2606:4700:4700::1111");
        assert_eq!(check_host("Exemple.FR.").unwrap(), "exemple.fr");
        assert!(check_host("192.168.1.10").unwrap_err().contains("Scanner de ports"));
    }

    #[test]
    fn the_service_answer_is_read_leniently() {
        let body = r#"{"error":false,"msg":null,"check":[{"port":443,"status":true},{"port":22,"status":false},{"port":80,"status":"open"},{"port":0,"status":true}],"host":"8.8.8.8"}"#;
        assert_eq!(parse_response(body).unwrap(), vec![(443, true), (22, false), (80, true)]);
        assert!(parse_response(r#"{"error":true,"msg":"Invalid host."}"#).unwrap_err().contains("Invalid host"));
        assert!(parse_response(r#"{"error":true,"msg":null}"#).unwrap_err().contains("sans détail"));
        assert!(parse_response(r#"{"error":false}"#).unwrap_err().contains("pas de résultat"));
        assert!(parse_response(r#"{"error":false,"check":[]}"#).unwrap_err().contains("aucun port"));
        assert!(parse_response("<html>").unwrap_err().contains("pas du JSON"));
    }

    /// Faux service : lit la requête entière (en-têtes et corps), répond `status`/`body`, renvoie ce qu'il a reçu.
    fn fake_service(status: &'static str, body: &'static str) -> (String, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut buffer = [0u8; 2048];
            loop {
                let n = stream.read(&mut buffer).unwrap();
                received.extend_from_slice(&buffer[..n]);
                let text = String::from_utf8_lossy(&received).into_owned();
                if let Some((head, rest)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|l| l.to_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
                        .unwrap_or(0);
                    if rest.len() >= length {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let reply = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            stream.write_all(reply.as_bytes()).unwrap();
            String::from_utf8_lossy(&received).into_owned()
        });
        (base, handle)
    }

    #[test]
    fn the_request_carries_only_the_host_and_the_ports() {
        let (base, handle) = fake_service("200 OK", r#"{"error":false,"msg":null,"check":[{"port":443,"status":true},{"port":22,"status":false}],"host":"8.8.8.8"}"#);
        let answers = query(&format!("{base}/api/v1/query"), "8.8.8.8", &[22, 443, 3389]).unwrap();
        let request = handle.join().unwrap();
        assert!(request.starts_with("POST /api/v1/query "), "{request}");
        assert!(request.to_lowercase().contains("content-type: application/json"), "{request}");
        let body = request.split_once("\r\n\r\n").unwrap().1;
        assert_eq!(serde_json::from_str::<Value>(body).unwrap(), json!({"host": "8.8.8.8", "ports": [22, 443, 3389]}));
        // Une réponse par port demandé, dans l'ordre ; un port absent de la réponse reste « sans réponse ».
        assert_eq!(answers, vec![(22, Some(false)), (443, Some(true)), (3389, None)]);
    }

    #[test]
    fn service_errors_are_explained() {
        let (base, handle) = fake_service("429 Too Many Requests", "");
        assert!(query(&base, "8.8.8.8", &[22]).unwrap_err().contains("Trop de demandes"));
        handle.join().unwrap();
        let (base, handle) = fake_service("422 Unprocessable Entity", r#"{"error":true,"msg":"Private addresses are not allowed."}"#);
        let error = query(&base, "8.8.8.8", &[22]).unwrap_err();
        assert!(error.contains("422") && error.contains("Private addresses are not allowed"), "{error}");
        handle.join().unwrap();
        let (base, handle) = fake_service("500 Internal Server Error", "oups");
        assert!(query(&base, "8.8.8.8", &[22]).unwrap_err().contains("500"));
        handle.join().unwrap();
        assert!(query("http://127.0.0.1:1/api", "8.8.8.8", &[22]).is_err());
    }

    fn context(own: bool, sockets: Option<Vec<Socket>>) -> Context {
        Context { target: "8.8.8.8".into(), own, service: "portchecker.io".into(), sockets, sockets_error: None }
    }

    fn row<'a>(output: &'a Output, port: &str) -> &'a Vec<String> {
        output.grid.as_ref().unwrap().rows.iter().find(|r| r[0] == port).unwrap_or_else(|| panic!("port {port} absent"))
    }

    #[test]
    fn the_verdict_crosses_the_internet_view_with_the_local_view() {
        let sockets = vec![socket(3389, "0.0.0.0", "svchost"), socket(8080, "0.0.0.0", "web"), socket(5432, "127.0.0.1", "postgres")];
        let answers: Answers = vec![(22, Some(true)), (3389, Some(true)), (8080, Some(false)), (5432, Some(false)), (9000, Some(false)), (443, None)];
        let plan = plan_ports(&[22, 3389, 8080, 5432, 9000, 443], &sockets);
        let output = report(&context(true, Some(sockets)), &plan, &answers);
        // Les ports joignables d'abord.
        let order: Vec<&str> = output.grid.as_ref().unwrap().rows.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(order, vec!["22", "3389", "443", "5432", "8080", "9000"]);
        assert!(row(&output, "3389")[5].starts_with("Exposé à Internet (risque élevé)"), "{:?}", row(&output, "3389"));
        assert_eq!(row(&output, "3389")[2], "OUVERT");
        assert_eq!(multitool_core::with_lang(multitool_core::Lang::En, || row(&report(&context(true, None), &plan, &answers), "3389")[2].clone()), "OPEN");
        assert_eq!(row(&output, "3389")[4], "svchost");
        assert!(row(&output, "22")[5].starts_with("Ouvert alors que rien n'écoute"), "{:?}", row(&output, "22"));
        assert!(row(&output, "8080")[5].starts_with("Protégé"), "{:?}", row(&output, "8080"));
        assert!(row(&output, "5432")[5].contains("qu'en local"));
        assert_eq!(row(&output, "9000")[5], "Fermé : rien n'écoute sur ce port.");
        assert!(row(&output, "443")[5].contains("relancez"));
        let summary = |key: &str| output.table.iter().find(|e| e.label == key).map(|e| e.value.clone()).unwrap();
        assert_eq!(summary("Adresse testée"), "8.8.8.8 (adresse publique de cette connexion)");
        assert!(summary("Joignables depuis Internet").starts_with("2 (22 SSH, 3389 "), "{}", summary("Joignables depuis Internet"));
        assert_eq!(summary("Sans réponse"), "1");
        assert!(output.text.starts_with("ATTENTION"), "{}", output.text);
        assert!(output.text.contains("portchecker.io"));
    }

    #[test]
    fn without_a_local_view_the_verdicts_stay_prudent() {
        let answers: Answers = vec![(80, Some(true)), (22, Some(false))];
        let output = report(&context(false, None), &plan_ports(&[80, 22], &[]), &answers);
        assert!(row(&output, "80")[5].starts_with("Joignable depuis Internet (risque faible)"), "{:?}", row(&output, "80"));
        assert!(row(&output, "22")[5].starts_with("Fermé ou filtré"));
        assert_eq!(row(&output, "22")[3], "—");
        assert_eq!(output.table[0].value, "8.8.8.8");
        assert!(output.text.contains("ne sont pas rapprochés"));
        assert!(!output.text.starts_with("ATTENTION"));
        // Rien d'ouvert sur sa propre connexion : le texte explique les causes courantes.
        let closed = report(&context(true, None), &plan_ports(&[22], &[]), &vec![(22, Some(false))]);
        assert!(closed.text.contains("CGNAT") && closed.text.contains("redirection de port"), "{}", closed.text);
        assert_eq!(closed.table.iter().find(|e| e.label == "Joignables depuis Internet").unwrap().value, "aucun");
    }

    #[test]
    fn skipped_listeners_and_unreadable_sockets_are_reported() {
        let plan = Plan { ports: vec![22], skipped: 3 };
        let mut ctx = context(true, None);
        ctx.sockets_error = Some("lecture impossible".into());
        let output = report(&ctx, &plan, &vec![(22, Some(false))]);
        assert!(output.text.contains("3 ports en écoute n'ont pas été testés"), "{}", output.text);
        assert!(output.text.contains("lecture impossible"));
        let one = report(&context(true, None), &Plan { ports: vec![22], skipped: 1 }, &vec![(22, Some(false))]);
        assert!(one.text.contains("1 port en écoute n'a pas été testé"), "{}", one.text);
    }

    #[test]
    fn the_input_is_checked_before_any_request() {
        let tool = InternetPortCheck;
        // Rien à tester : ni port, ni case des ports en écoute.
        let error = tool.run(&Input::new().with("host", "8.8.8.8").with("ports", "").with("listening", true)).unwrap_err().to_string();
        assert!(error.contains("Indiquez les ports"), "{error}");
        let error = tool.run(&Input::new().with("host", "8.8.8.8").with("ports", "1-30")).unwrap_err().to_string();
        assert!(error.contains("30 ports") && error.contains("20"), "{error}");
        let error = tool.run(&Input::new().with("host", "192.168.1.1").with("ports", "22")).unwrap_err().to_string();
        assert!(error.contains("privée"), "{error}");
        assert!(tool.run(&Input::new().with("host", "8.8.8.8").with("ports", "0")).is_err());
    }

    #[test]
    fn a_whole_run_goes_through_both_services() {
        let (ip_url, ip_handle) = fake_service("200 OK", "8.8.4.4\n");
        let (check_url, check_handle) = fake_service("200 OK", r#"{"error":false,"msg":null,"check":[{"port":22,"status":true},{"port":8443,"status":false}],"host":"8.8.4.4"}"#);
        std::env::set_var("MULTITOOL_PUBLIC_IP_URL", ip_url);
        std::env::set_var("MULTITOOL_PORTCHECK_URL", format!("{check_url}/api/v1/query"));
        let result = InternetPortCheck.run(&Input::new().with("host", "").with("ports", "22, 8443").with("listening", false));
        std::env::remove_var("MULTITOOL_PUBLIC_IP_URL");
        std::env::remove_var("MULTITOOL_PORTCHECK_URL");
        let output = result.unwrap();
        ip_handle.join().unwrap();
        let request = check_handle.join().unwrap();
        assert!(request.contains(r#""host":"8.8.4.4""#) && request.contains("[22,8443]"), "{request}");
        assert_eq!(row(&output, "22")[2], "OUVERT");
        assert_eq!(row(&output, "8443")[2], "fermé ou filtré");
        assert_eq!(output.table[0].value, "8.8.4.4 (adresse publique de cette connexion)");
        assert!(output.table.iter().any(|e| e.label == "Service interrogé" && e.value.starts_with("127.0.0.1:")));
    }

    #[test]
    fn the_service_name_is_taken_from_the_url() {
        assert_eq!(service_host("https://portchecker.io/api/v1/query"), "portchecker.io");
        assert_eq!(service_host("http://127.0.0.1:8080"), "127.0.0.1:8080");
        assert_eq!(service_host("portchecker.io"), "portchecker.io");
    }
}
