//! « Bande passante par application » : écoute l'interface quelques secondes et dit **quel programme envoie et reçoit
//! combien**, en rattachant chaque paquet à sa connexion dans la table du système (`attribution.rs`).
//!
//! La capture passe par libpcap / Npcap (comme « Capture de paquets en direct »), en mode normal : seul le trafic de
//! cette machine est compté. Les octets sont ceux de la couche IP (en-têtes IP compris, sans la trame Ethernet).

mod attribution;

use std::net::IpAddr;
use std::time::{Duration, Instant};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::i18n::LocalDecimal;
use multitool_core::{Field, Grid, Input, Output, ProgressUpdate, Treemap, TreemapNode, Utility, UtilityError, UtilityInfo};
use serde_json::json;

use self::attribution::{Sockets, Tally};
use super::listening_ports::{read_sockets, Socket};
use super::packet_capture::flow::datagram;
use super::packet_capture::pcap::{self, Capture, Next};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(BandwidthByApp));
}

pub struct BandwidthByApp;

/// Durée de la mesure, en secondes : bornes et valeur proposée.
const MIN_SECONDS: u64 = 3;
const MAX_SECONDS: u64 = 120;
const DEFAULT_SECONDS: u64 = 15;
/// Les connexions sont relues toutes les 2 secondes : celles qui s'ouvrent pendant la mesure sont rattachées aussi.
const REFRESH_EVERY: Duration = Duration::from_secs(2);

impl Utility for BandwidthByApp {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "bandwidth_by_app",
            tr("Bande passante par application", "Bandwidth by application"),
            tr("Écoute le réseau quelques secondes et indique quel programme envoie et reçoit combien (octets, débit, connexions, correspondant principal).", "Listens to the network for a few seconds and shows which program sends and receives how much (bytes, rate, connections, main peer)."),
            "Réseau",
        )
        .order(145)
    }

    fn fields(&self) -> Vec<Field> {
        let interfaces = pcap::list_interfaces().map(|list| pcap::arrange(list, pcap::outgoing_address()));
        let (options, default): (Vec<(String, String)>, Option<String>) = match &interfaces {
            Ok((list, default)) if !list.is_empty() => (list.iter().map(|i| (i.name.clone(), i.label())).collect(), default.clone()),
            _ => (vec![(String::new(), tr("(aucune interface : libpcap / Npcap manquant ou droits insuffisants)", "(no interface: libpcap / Npcap missing or insufficient rights)").into())], None),
        };
        let refs: Vec<(&str, &str)> = options.iter().map(|(v, l)| (v.as_str(), l.as_str())).collect();
        let mut interface = Field::select("interface", tr("Interface à écouter", "Interface to listen on"), &refs);
        if let Some(default) = default {
            interface = interface.default_value(json!(default));
        }
        vec![
            interface,
            Field::number("seconds", tr("Durée de la mesure (secondes, de 3 à 120)", "Measurement duration (seconds, from 3 to 120)"))
                .range(MIN_SECONDS as f64, MAX_SECONDS as f64)
                .default_value(json!(DEFAULT_SECONDS)),
            Field::checkbox("internal", tr("Compter aussi les échanges entre programmes de cette machine (boucle locale, 127.0.0.1)", "Also count exchanges between programs on this machine (loopback, 127.0.0.1)")).default_value(json!(false)),
        ]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        self.run_with_progress(input, &|_| {})
    }

    fn run_with_progress(&self, input: &Input, progress: &dyn Fn(ProgressUpdate)) -> Result<Output, UtilityError> {
        let interface = input.string("interface");
        if interface.is_empty() {
            return Err(UtilityError::InvalidInput(match pcap::list_interfaces() {
                Err(e) => e,
                Ok(_) => tf!("Aucune interface disponible. {}", "No interface available. {}", pcap::install_hint()),
            }));
        }
        let seconds = match input.number("seconds") {
            None => DEFAULT_SECONDS,
            Some(n) if n.is_finite() && n >= MIN_SECONDS as f64 && n <= MAX_SECONDS as f64 => n as u64,
            Some(_) => return Err(UtilityError::InvalidInput(tf!("La durée doit être comprise entre {MIN_SECONDS} et {MAX_SECONDS} secondes.", "The duration must be between {MIN_SECONDS} and {MAX_SECONDS} seconds."))),
        };
        // « tcp or udp » : le reste (ARP, ICMP…) ne pèse presque rien et n'a pas de port à rattacher.
        let mut capture = Capture::open(&interface, false, "tcp or udp").map_err(UtilityError::Failed)?;
        let mut sockets = Sockets::default();
        if let Ok(list) = pcap::list_interfaces() {
            sockets.add_local(list.iter().filter(|i| i.name == interface).flat_map(|i| i.addrs.iter().map(|a| IpAddr::V4(*a))));
        }
        let first = read_sockets().map_err(UtilityError::Failed)?;
        sockets.merge(&first);
        let link = capture.link_type;
        let measured = measure(
            &mut || capture.next(),
            link,
            Duration::from_secs(seconds),
            &mut sockets,
            || read_sockets().ok(),
            Tally::new(input.bool("internal")),
            progress,
        )
        .map_err(UtilityError::Failed)?;
        Ok(report(&measured.tally, measured.elapsed, &interface, capture.kernel_drops()))
    }
}

struct Measured {
    tally: Tally,
    elapsed: Duration,
}

/// Lit les paquets pendant `duration` et les compte. `next` rend le paquet suivant, `reload` relit la table des connexions.
fn measure(
    next: &mut dyn FnMut() -> Next,
    link: i32,
    duration: Duration,
    sockets: &mut Sockets,
    mut reload: impl FnMut() -> Option<Vec<Socket>>,
    mut tally: Tally,
    progress: &dyn Fn(ProgressUpdate),
) -> Result<Measured, String> {
    let start = Instant::now();
    let mut last_reload = start;
    let mut last_progress = start;
    let mut packets = 0u64;
    // Écart minimal avant un relevé demandé par une connexion inconnue : assez long pour ne pas passer son temps à relire
    // la table (sous Windows un relevé prend plusieurs centaines de millisecondes).
    let mut gap = Duration::from_millis(300);
    loop {
        let elapsed = start.elapsed();
        if elapsed >= duration {
            return Ok(finish(tally, sockets, &mut reload, elapsed));
        }
        let since = last_reload.elapsed();
        if since >= REFRESH_EVERY || (tally.needs_reload() && since >= gap) {
            let began = Instant::now();
            if let Some(list) = reload() {
                sockets.merge(&list);
                tally.resolve(sockets);
            }
            gap = gap.max(began.elapsed() * 3);
            last_reload = Instant::now();
        }
        if last_progress.elapsed() >= Duration::from_millis(250) {
            progress(ProgressUpdate::new(
                elapsed.as_secs_f64() / duration.as_secs_f64(),
                tf!("Mesure en cours : {packets} paquets lus, {} vus passer", "Measuring: {packets} packets read, {} seen going by", bytes_text(tally.total_up + tally.total_down)),
            ));
            last_progress = Instant::now();
        }
        match next() {
            Next::Packet(raw) => {
                packets += 1;
                if let Some(packet) = datagram(link, &raw.data) {
                    tally.add(sockets, &packet);
                }
            }
            Next::Timeout => std::thread::sleep(Duration::from_millis(5)),
            Next::End => return Ok(finish(tally, sockets, &mut reload, elapsed)),
            Next::Failed(message) => return Err(tf!("Lecture de l'interface interrompue : {message}", "Reading of the interface interrupted: {message}")),
        }
    }
}

/// Dernier relevé de la table : rattache ce qui peut l'être encore.
fn finish(mut tally: Tally, sockets: &mut Sockets, reload: &mut impl FnMut() -> Option<Vec<Socket>>, elapsed: Duration) -> Measured {
    if let Some(list) = reload() {
        sockets.merge(&list);
    }
    tally.resolve(sockets);
    Measured { tally, elapsed }
}

/// « 1,5 Mo » / « 1.5 MB » : octets avec les unités de la langue, une décimale à partir du Ko.
fn bytes_text(bytes: u64) -> String {
    let units: [&str; 4] = if multitool_core::is_en() { ["KB", "MB", "GB", "TB"] } else { ["Ko", "Mo", "Go", "To"] };
    if bytes < 1024 {
        return format!("{bytes} {}", tr("o", "B"));
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", units[unit]).local_decimal()
}

/// Débit moyen : « 12,3 Ko/s ».
fn rate_text(bytes: u64, seconds: f64) -> String {
    if bytes == 0 || seconds <= 0.0 {
        return "—".into();
    }
    format!("{}/s", bytes_text((bytes as f64 / seconds).round() as u64))
}

fn program_text(name: &str, pids: &std::collections::BTreeSet<u32>) -> String {
    let name = attribution::display_name(name);
    match pids.len() {
        0 => name,
        1 => tf!("{name} (PID {})", "{name} (PID {})", pids.iter().next().unwrap_or(&0)),
        n => tf!("{name} ({n} processus)", "{name} ({n} processes)"),
    }
}

/// Résultat lisible : synthèse, tableau par programme (du plus bavard au plus discret) et carte proportionnelle.
fn report(tally: &Tally, elapsed: Duration, interface: &str, drops: u64) -> Output {
    let seconds = elapsed.as_secs_f64().max(0.001);
    let ranking = tally.ranking();
    let mut grid = Grid::new(&[tr("Programme", "Program"), tr("Envoyé", "Sent"), tr("Reçu", "Received"), tr("Débit d'envoi", "Send rate"), tr("Débit de réception", "Receive rate"), tr("Paquets", "Packets"), tr("Connexions", "Connections"), tr("Correspondant principal", "Main peer")]);
    let mut nodes = Vec::new();
    for (name, usage) in &ranking {
        let label = program_text(name, &usage.pids);
        grid.push(vec![
            label.clone(),
            bytes_text(usage.up),
            bytes_text(usage.down),
            rate_text(usage.up, seconds),
            rate_text(usage.down, seconds),
            usage.packets.to_string(),
            usage.connections.len().to_string(),
            usage.top_peer().map(|ip| ip.to_string()).unwrap_or_else(|| "—".into()),
        ]);
        nodes.push(TreemapNode {
            label: label.clone(),
            size: usage.total(),
            group: usize::from(usage.up > usage.down),
            detail: tf!("{label} : {} envoyés, {} reçus", "{label}: {} sent, {} received", bytes_text(usage.up), bytes_text(usage.down)),
            ..TreemapNode::default()
        });
    }
    let total = tally.total_up + tally.total_down;
    let attributed = total.saturating_sub(tally.unattributed.total());
    let share = (attributed * 100).checked_div(total).unwrap_or(100);
    let mut rows = vec![
        (tr("Interface", "Interface"), interface.to_string()),
        (tr("Durée de la mesure", "Measurement duration"), format!("{seconds:.1} s").local_decimal()),
        (tr("Envoyé", "Sent"), format!("{} ({})", bytes_text(tally.total_up), rate_text(tally.total_up, seconds))),
        (tr("Reçu", "Received"), format!("{} ({})", bytes_text(tally.total_down), rate_text(tally.total_down, seconds))),
        (tr("Programmes vus", "Programs seen"), tally.apps.len().to_string()),
        (tr("Part rattachée à un programme", "Share attributed to a program"), format!("{share} %")),
    ];
    if tally.internal_bytes > 0 {
        rows.push((tr("Échanges internes laissés de côté", "Internal exchanges left out"), bytes_text(tally.internal_bytes)));
    }
    let mut out = Output::table(rows).with_grid(grid);
    nodes.retain(|node| node.size > 0);
    if !nodes.is_empty() {
        out = out.with_treemap(Treemap {
            caption: tf!("Carte du trafic par programme pendant {seconds:.0} secondes : la surface est proportionnelle aux octets envoyés et reçus", "Traffic map by program over {seconds:.0} seconds: the area is proportional to the bytes sent and received"),
            groups: vec![tr("Surtout reçu", "Mostly received").into(), tr("Surtout envoyé", "Mostly sent").into()],
            action: String::new(),
            nodes,
        });
    }
    let mut notes = Vec::new();
    if total == 0 {
        notes.push(tr("Aucun trafic vu pendant la mesure : lancez un téléchargement ou ouvrez une page pendant que l'outil écoute, ou vérifiez l'interface choisie.", "No traffic seen during the measurement: start a download or open a page while the tool is listening, or check the chosen interface.").to_string());
    }
    if tally.apps.contains_key(attribution::UNREADABLE) {
        notes.push(tr("Programme non lisible pour certaines connexions : relancez Multitool en administrateur (ou avec sudo) pour voir ceux des autres comptes.", "Program unreadable for some connections: run Multitool again as administrator (or with sudo) to see those of other accounts.").to_string());
    }
    if tally.unattributed.packets > 0 {
        notes.push(tr("« Non attribué » : connexions apparues et disparues entre deux relevés de la table du système (très brèves), ou trafic que le système ne rattache pas à un programme.", "“Unassigned”: connections that appeared and disappeared between two readings of the system table (very short-lived), or traffic the system does not tie to a program.").to_string());
    }
    if drops > 0 {
        notes.push(tf!("Le système a perdu {drops} paquets faute de temps : les chiffres sont un peu en dessous de la réalité.", "The system dropped {drops} packets for lack of time: the figures are slightly below reality."));
    }
    notes.push(tr("Octets comptés : couche IP (en-têtes compris), sans la trame Ethernet ; les paquets ICMP et ARP ne sont pas comptés. Le trafic chiffré (VPN) apparaît sous le programme du VPN.", "Bytes counted: IP layer (headers included), without the Ethernet frame; ICMP and ARP packets are not counted. Encrypted traffic (VPN) appears under the VPN program.").to_string());
    out.with_text(notes.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::super::packet_capture::pcap::RawPacket;
    use super::*;

    const ME: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const SERVER: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    /// Trame Ethernet + IPv4 + en-tête TCP ou UDP (seuls les ports comptent) de `payload` octets de données.
    fn frame(proto: u8, src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: usize) -> Vec<u8> {
        let header = if proto == 6 { 20 } else { 8 };
        let total = (20 + header + payload) as u16;
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&[0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0, 0, 64, proto, 0, 0]);
        f.extend_from_slice(&src.octets());
        f.extend_from_slice(&dst.octets());
        f.extend_from_slice(&sport.to_be_bytes());
        f.extend_from_slice(&dport.to_be_bytes());
        f.resize(14 + total as usize, 0);
        f
    }

    fn raw(data: Vec<u8>) -> Next {
        Next::Packet(RawPacket { ts_sec: 0, ts_usec: 0, wire_len: data.len() as u32, data })
    }

    fn firefox() -> Socket {
        Socket { proto: "TCP", local: IpAddr::V4(ME), port: 50000, remote: format!("{SERVER}:443"), state: String::new(), pid: Some(4242), process: "firefox".into() }
    }

    #[test]
    fn a_measure_counts_every_packet_of_the_window_and_reports_the_programs() {
        let mut queue = vec![
            raw(frame(6, ME, 50000, SERVER, 443, 1000)),
            raw(frame(6, SERVER, 443, ME, 50000, 9000)),
            raw(frame(6, SERVER, 443, ME, 50000, 9000)),
            raw(frame(17, ME, 60000, SERVER, 53, 30)),
            raw(vec![1, 2, 3]),
        ];
        queue.reverse();
        let mut sockets = Sockets::default();
        sockets.merge(&[firefox()]);
        let measured = measure(
            &mut || queue.pop().unwrap_or(Next::Timeout),
            1,
            Duration::from_millis(150),
            &mut sockets,
            || None,
            Tally::new(false),
            &|_| {},
        )
        .unwrap();
        let tally = &measured.tally;
        assert_eq!(tally.apps["firefox"].up, 1040);
        assert_eq!(tally.apps["firefox"].down, 18_080);
        assert_eq!(tally.unattributed.up, 20 + 8 + 30, "le paquet UDP vers le port 53 n'a pas de socket connu");
        let out = report(tally, Duration::from_secs(10), "eth0", 0);
        let grid = out.grid.expect("tableau");
        assert_eq!(grid.rows[0][0], "firefox (PID 4242)");
        assert_eq!(grid.rows[0][1], "1,0 Ko");
        assert_eq!(grid.rows[0][2], "17,7 Ko");
        assert_eq!(grid.rows[0][3], "104 o/s");
        assert_eq!(grid.rows[0][7], SERVER.to_string());
        assert!(grid.rows.last().unwrap()[0].starts_with("Non attribué"));
        assert!(out.treemap.is_some());
        assert!(out.text.contains("Non attribué"));
    }

    #[test]
    fn a_failed_read_stops_the_measure_with_a_clear_message() {
        let mut sockets = Sockets::default();
        let error = measure(&mut || Next::Failed("carte retirée".into()), 1, Duration::from_secs(5), &mut sockets, || None, Tally::new(false), &|_| {})
            .err()
            .unwrap();
        assert!(error.contains("carte retirée"), "{error}");
    }

    #[test]
    fn a_connection_unknown_at_first_is_attributed_by_the_next_reading_of_the_table() {
        let mut sockets = Sockets::default();
        sockets.add_local([IpAddr::V4(ME)]);
        let mut reloads = 0;
        let mut sent = false;
        let measured = measure(
            &mut || {
                if !sent {
                    sent = true;
                    return raw(frame(6, ME, 50000, SERVER, 443, 100));
                }
                Next::Timeout
            },
            1,
            Duration::from_millis(900),
            &mut sockets,
            || {
                // La connexion n'est dans la table qu'à partir du deuxième relevé.
                reloads += 1;
                (reloads >= 2).then(|| vec![firefox()])
            },
            Tally::new(false),
            &|_| {},
        )
        .unwrap();
        assert!(reloads >= 2, "un relevé demandé par la connexion inconnue, puis le relevé final : {reloads}");
        assert_eq!(measured.tally.apps["firefox"].up, 140);
        assert_eq!(measured.tally.unattributed.packets, 0, "plus rien de non attribué");
    }

    #[test]
    fn periodic_readings_do_not_replay_while_every_connection_is_known() {
        let mut sockets = Sockets::default();
        sockets.merge(&[firefox()]);
        let mut reloads = 0;
        let mut queue = vec![raw(frame(6, ME, 50000, SERVER, 443, 100))];
        let measured = measure(
            &mut || queue.pop().unwrap_or(Next::Timeout),
            1,
            Duration::from_millis(700),
            &mut sockets,
            || {
                reloads += 1;
                None
            },
            Tally::new(false),
            &|_| {},
        )
        .unwrap();
        assert_eq!(reloads, 1, "seulement le relevé final : {reloads}");
        assert_eq!(measured.tally.apps["firefox"].up, 140);
    }

    #[test]
    fn sizes_and_rates_are_written_in_french_units() {
        assert_eq!(bytes_text(0), "0 o");
        assert_eq!(bytes_text(1023), "1023 o");
        assert_eq!(bytes_text(1536), "1,5 Ko");
        assert_eq!(bytes_text(5 * 1024 * 1024), "5,0 Mo");
        assert_eq!(bytes_text(3 * 1024 * 1024 * 1024), "3,0 Go");
        assert_eq!(rate_text(0, 10.0), "—");
        assert_eq!(rate_text(10_240, 10.0), "1,0 Ko/s");
    }

    #[test]
    fn an_empty_measure_says_so_and_the_duration_is_checked() {
        let out = report(&Tally::new(false), Duration::from_secs(5), "eth0", 0);
        assert!(out.text.contains("Aucun trafic vu"));
        let input = Input::default().with("interface", json!("lo")).with("seconds", json!(1));
        let message = BandwidthByApp.run(&input).unwrap_err().to_string();
        assert!(message.contains("entre 3 et 120"), "{message}");
        let none = Input::default().with("interface", json!(""));
        assert!(BandwidthByApp.run(&none).is_err());
    }
}
