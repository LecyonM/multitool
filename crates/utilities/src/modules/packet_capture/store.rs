//! Mémoire de la capture : les derniers paquets (bornée), consultation par curseur, statistiques,
//! synthèse et export. Le détail d'un paquet est recalculé à la demande pour économiser la mémoire.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{format_size, Grid, LiveDetail, LivePoll, LiveSection, Output};

use super::anomalies;
use super::dissect::{dissect, link_name};
use super::filter::Filter;
use super::flow::{follow, readable, tcp_segment};
use super::model::{hex_dump, Summary};
use super::pcap::{write_pcap, RawPacket};

/// Nombre maximal de paquets conservés (les plus anciens sont oubliés au-delà).
pub const MAX_PACKETS: usize = 30_000;
/// Lignes envoyées à l'interface à chaque rafraîchissement.
const POLL_BATCH: usize = 2_000;

pub struct Stored {
    pub no: u64,
    pub ts_sec: i64,
    pub ts_usec: u32,
    pub rel: f64,
    pub wire_len: u32,
    pub data: Vec<u8>,
    pub summary: Summary,
}

#[derive(Default)]
struct Inner {
    packets: VecDeque<Stored>,
    next_no: u64,
    start: Option<(i64, u32)>,
    total: u64,
    bytes: u64,
}

pub struct Store {
    link: i32,
    inner: Mutex<Inner>,
}

/// Verrouille un mutex même si une autre tâche a planté en le tenant.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Store {
    pub fn new(link: i32) -> Self {
        Store { link, inner: Mutex::new(Inner { next_no: 1, ..Inner::default() }) }
    }

    /// Ajoute un paquet capturé : le décode, calcule son temps relatif au premier paquet et met à jour les statistiques ; les plus anciens sont oubliés au-delà de la capacité.
    pub fn push(&self, raw: RawPacket) {
        let d = dissect(self.link, &raw.data);
        let summary = Summary { src: d.src, dst: d.dst, proto: d.proto, info: d.info, facts: d.facts, len: raw.wire_len };
        let mut inner = lock(&self.inner);
        let start = *inner.start.get_or_insert((raw.ts_sec, raw.ts_usec));
        let rel = (raw.ts_sec - start.0) as f64 + (f64::from(raw.ts_usec) - f64::from(start.1)) / 1_000_000.0;
        let no = inner.next_no;
        inner.next_no += 1;
        inner.total += 1;
        inner.bytes += u64::from(raw.wire_len);
        if inner.packets.len() >= MAX_PACKETS {
            inner.packets.pop_front();
        }
        inner.packets.push_back(Stored {
            no,
            ts_sec: raw.ts_sec,
            ts_usec: raw.ts_usec,
            rel: rel.max(0.0),
            wire_len: raw.wire_len,
            data: raw.data,
            summary,
        });
    }

    /// Efface tous les paquets conservés et remet la numérotation à 1.
    pub fn clear(&self) {
        *lock(&self.inner) = Inner { next_no: 1, ..Inner::default() };
    }

    /// (paquets vus depuis le début, octets vus, paquets conservés)
    pub fn counters(&self) -> (u64, u64, usize) {
        let inner = lock(&self.inner);
        (inner.total, inner.bytes, inner.packets.len())
    }

    pub fn poll(&self, cursor: u64, filter: &Filter) -> LivePoll {
        let inner = lock(&self.inner);
        let mut poll = LivePoll { cursor, total: inner.packets.len() as u64, ..LivePoll::default() };
        let Some(first) = inner.packets.front().map(|p| p.no) else { return poll };
        let from = cursor.saturating_add(1).max(first);
        let skip = (from - first) as usize;
        for packet in inner.packets.iter().skip(skip) {
            poll.cursor = packet.no;
            if filter.matches(&packet.summary) {
                poll.rows.push(vec![
                    packet.no.to_string(),
                    format!("{:.6}", packet.rel),
                    packet.summary.src.clone(),
                    packet.summary.dst.clone(),
                    packet.summary.proto.clone(),
                    packet.wire_len.to_string(),
                    packet.summary.info.clone(),
                ]);
                if poll.rows.len() >= POLL_BATCH {
                    break;
                }
            }
        }
        poll
    }

    pub fn detail(&self, no: u64) -> Option<LiveDetail> {
        let (data, wire_len, rel) = {
            let inner = lock(&self.inner);
            let first = inner.packets.front()?.no;
            let p = inner.packets.get(no.checked_sub(first)? as usize)?;
            (p.data.clone(), p.wire_len, p.rel)
        };
        let d = dissect(self.link, &data);
        let mut sections = vec![LiveSection {
            title: tf!("Trame {no}", "Frame {no}"),
            rows: vec![
                (tr("Instant", "Time").into(), tf!("{rel:.6} s après le début de la capture", "{rel:.6} s after the start of the capture")),
                (tr("Taille sur le câble", "Size on the wire").into(), tf!("{wire_len} octets", "{wire_len} bytes")),
                (tr("Taille capturée", "Captured size").into(), tf!("{} octets{}", "{} bytes{}", data.len(), if (data.len() as u32) < wire_len { tr(" (tronquée)", " (truncated)") } else { "" })),
                (tr("Interface (liaison)", "Interface (link)").into(), link_name(self.link)),
            ],
        }];
        sections.extend(d.layers.iter().map(|l| LiveSection { title: l.name.clone(), rows: l.fields.clone() }));
        if let Some(text) = &d.text {
            sections.push(LiveSection { title: tr("Contenu lisible (texte)", "Readable content (text)").into(), rows: vec![(tr("Texte", "Text").into(), text.clone())] });
        }
        sections.extend(self.follow_section(&data));
        Some(LiveDetail {
            title: tf!("Paquet {no} : {}", "Packet {no}: {}", d.info),
            explain: d.explain,
            sections,
            hex: hex_dump(&data),
            chart: None,
        })
    }

    /// Section « Suivre le flux TCP » : ce que chaque côté de la conversation du paquet a envoyé, remonté dans l'ordre à partir des paquets conservés.
    /// `None` si ce n'est pas du TCP ou si la conversation n'a échangé aucune donnée.
    fn follow_section(&self, data: &[u8]) -> Option<LiveSection> {
        let selected = tcp_segment(self.link, data)?;
        let followed = {
            let inner = lock(&self.inner);
            follow(&selected, inner.packets.iter().filter_map(|p| tcp_segment(self.link, &p.data)))
        };
        if followed.to_server_total == 0 && followed.to_client_total == 0 {
            return None;
        }
        let end = |(ip, port): (std::net::IpAddr, u16)| if ip.is_ipv6() { format!("[{ip}]:{port}") } else { format!("{ip}:{port}") };
        let mut rows = vec![
            (tr("Conversation", "Conversation").to_string(), tf!("{} ⇄ {} ({} paquet(s) dans la capture)", "{} ⇄ {} ({} packet(s) in the capture)", end(followed.client), end(followed.server), followed.packets)),
            (tr("Volume", "Volume").to_string(), tf!("{} octet(s) envoyés par le client, {} par le serveur", "{} byte(s) sent by the client, {} by the server", followed.to_server_total, followed.to_client_total)),
        ];
        if followed.missing > 0 {
            rows.push((tr("Attention", "Warning").to_string(), tf!("{} octet(s) manquent dans la capture (paquets perdus, trop anciens ou ignorés par le filtre de capture) : repères « absent(s) » dans le texte.", "{} byte(s) are missing from the capture (lost packets, too old or ignored by the capture filter): see the “missing” marks in the text.", followed.missing)));
        }
        rows.push((tf!("Client → serveur ({})", "Client → server ({})", end(followed.server)), readable(&followed.to_server, followed.to_server_total, 6_000)));
        rows.push((tf!("Serveur → client ({})", "Server → client ({})", end(followed.client)), readable(&followed.to_client, followed.to_client_total, 6_000)));
        Some(LiveSection { title: tr("Suivre le flux TCP", "Follow the TCP stream").into(), rows })
    }

    /// Synthèse des paquets retenus par le filtre : volume, durée, débit moyen, répartition par protocole et conversations les plus lourdes.
    pub fn summary(&self, filter: &Filter, status: &str) -> Output {
        struct Conv {
            packets: u64,
            bytes: u64,
            protos: BTreeMap<String, u64>,
        }
        let mut protos: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        let mut convs: HashMap<(String, String), Conv> = HashMap::new();
        let mut names: HashMap<String, u64> = HashMap::new();
        let (mut packets, mut bytes, mut last) = (0u64, 0u64, 0f64);
        let mut first = f64::MAX;
        let found;
        {
            let inner = lock(&self.inner);
            found = anomalies::detect(self.link, inner.packets.iter().filter(|p| filter.matches(&p.summary)).map(|p| p.data.as_slice()));
            for p in inner.packets.iter().filter(|p| filter.matches(&p.summary)) {
                let s = &p.summary;
                packets += 1;
                bytes += u64::from(p.wire_len);
                first = first.min(p.rel);
                last = last.max(p.rel);
                let e = protos.entry(s.proto.clone()).or_default();
                e.0 += 1;
                e.1 += u64::from(p.wire_len);
                let key = if s.src <= s.dst { (s.src.clone(), s.dst.clone()) } else { (s.dst.clone(), s.src.clone()) };
                let conv = convs.entry(key).or_insert_with(|| Conv { packets: 0, bytes: 0, protos: BTreeMap::new() });
                conv.packets += 1;
                conv.bytes += u64::from(p.wire_len);
                *conv.protos.entry(s.proto.clone()).or_default() += 1;
                for n in &s.facts.names {
                    *names.entry(n.to_lowercase()).or_default() += 1;
                }
            }
        }
        let duration = if packets > 1 { (last - first).max(0.0) } else { 0.0 };
        let rate = if duration > 0.0 { format!("{}/s", format_size((bytes as f64 / duration) as u64)) } else { "—".into() };
        let mut by_proto: Vec<_> = protos.into_iter().collect();
        by_proto.sort_by_key(|entry| std::cmp::Reverse(entry.1 .1));
        let proto_line = by_proto
            .iter()
            .take(8)
            .map(|(name, (n, b))| tf!("{name} : {n} paquet(s), {} ({} %)", "{name}: {n} packet(s), {} ({} %)", format_size(*b), (b * 100).checked_div(bytes).unwrap_or(0)))
            .collect::<Vec<_>>()
            .join("\n");
        let table = vec![
            (tr("État", "State"), status.to_string()),
            (tr("Paquets (filtre appliqué)", "Packets (filter applied)"), packets.to_string()),
            (tr("Volume", "Volume"), format_size(bytes)),
            (tr("Durée couverte", "Time covered"), format!("{duration:.1} s")),
            (tr("Débit moyen", "Average rate"), rate),
            (tr("Répartition par protocole", "Breakdown by protocol"), if proto_line.is_empty() { "—".into() } else { proto_line }),
            (tr("Anomalies détectées", "Anomalies detected"), if found.is_empty() { tr("aucune", "none").to_string() } else { tf!("{} (voir le texte ci-dessous)", "{} (see the text below)", found.len()) }),
        ];
        let mut grid = Grid::new(&[tr("Machine A", "Machine A"), tr("Machine B", "Machine B"), tr("Paquets", "Packets"), tr("Volume", "Volume"), tr("Protocoles", "Protocols")]);
        let mut ranked: Vec<_> = convs.into_iter().collect();
        ranked.sort_by_key(|entry| std::cmp::Reverse(entry.1.bytes));
        for ((a, b), conv) in ranked.into_iter().take(20) {
            let mut kinds: Vec<_> = conv.protos.into_iter().collect();
            kinds.sort_by_key(|kind| std::cmp::Reverse(kind.1));
            grid.push(vec![
                a,
                b,
                conv.packets.to_string(),
                format_size(conv.bytes),
                kinds.into_iter().take(3).map(|(k, _)| k).collect::<Vec<_>>().join(", "),
            ]);
        }
        let mut seen: Vec<_> = names.into_iter().collect();
        seen.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let names_text = if seen.is_empty() {
            tr("Aucun nom de site vu pour l'instant (requêtes DNS, noms HTTP ou SNI TLS).", "No site name seen yet (DNS queries, HTTP names or TLS SNI).").to_string()
        } else {
            tf!(
                "Noms vus dans le trafic (requêtes DNS, sites HTTP, noms TLS) :\n{}", "Names seen in the traffic (DNS queries, HTTP sites, TLS names):\n{}",
                seen.iter().take(40).map(|(n, c)| format!("  {n}  ×{c}")).collect::<Vec<_>>().join("\n")
            )
        };
        let text = if found.is_empty() {
            names_text
        } else {
            let list = found.iter().map(|a| tf!("- [{}] {} : {}", "- [{}] {}: {}", crate::modules::network_tools::services::level_label(a.level), a.title, a.detail)).collect::<Vec<_>>().join("\n");
            tf!("Anomalies détectées (indices à vérifier, pas des preuves) :\n{list}\n\n{names_text}", "Anomalies detected (clues to check, not proof):\n{list}\n\n{names_text}")
        };
        Output::table(table).with_grid(grid).with_text(text)
    }

    pub fn export(&self, format: &str, filter: &Filter, path: &str) -> Result<String, String> {
        let wanted = match format {
            "pcap" => "pcap",
            "csv" => "csv",
            other => return Err(tf!("Format d'export inconnu : {other}", "Unknown export format: {other}")),
        };
        let mut target = PathBuf::from(path);
        if !target.extension().is_some_and(|e| e.eq_ignore_ascii_case(wanted)) {
            target.as_mut_os_string().push(format!(".{wanted}"));
        }
        let link = self.link;
        let inner = lock(&self.inner);
        let selected: Vec<&Stored> = inner.packets.iter().filter(|p| filter.matches(&p.summary)).collect();
        if selected.is_empty() {
            return Err(tr("Aucun paquet à enregistrer (la capture est vide ou le filtre ne laisse rien passer).", "No packet to save (the capture is empty or the filter lets nothing through).").into());
        }
        let written = |e: std::io::Error| tf!("Impossible d'écrire « {} » : {e}", "Cannot write “{}”: {e}", target.display());
        if wanted == "pcap" {
            write_pcap(&target, link, selected.iter().map(|p| (p.ts_sec, p.ts_usec, p.wire_len, p.data.as_slice()))).map_err(written)?;
        } else {
            let mut out = String::from(tr("\u{feff}No;Heure (s);Source;Destination;Protocole;Longueur;Info;Explication\n", "\u{feff}No;Time (s);Source;Destination;Protocol;Length;Info;Explanation\n"));
            let quote = |t: &str| format!("\"{}\"", t.replace('"', "\"\""));
            for p in &selected {
                let d = dissect(link, &p.data);
                out.push_str(&format!(
                    "{};{:.6};{};{};{};{};{};{}\n",
                    p.no,
                    p.rel,
                    quote(&p.summary.src),
                    quote(&p.summary.dst),
                    quote(&p.summary.proto),
                    p.wire_len,
                    quote(&p.summary.info),
                    quote(&d.explain)
                ));
            }
            fs::write(&target, out).map_err(written)?;
        }
        Ok(target.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::super::dissect::tests::{eth, ipv4, tcp, udp, A, B};
    use super::*;

    fn raw(sec: i64, usec: u32, data: Vec<u8>) -> RawPacket {
        let wire_len = data.len() as u32;
        RawPacket { ts_sec: sec, ts_usec: usec, wire_len, data }
    }

    fn dns_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        eth(0x0800, &ipv4(17, A, B, &udp(40000, 53, &q)))
    }

    fn web() -> Vec<u8> {
        eth(0x0800, &ipv4(6, A, B, &tcp(50000, 80, 0x02, b"")))
    }

    fn filled() -> Store {
        let s = Store::new(1);
        s.push(raw(100, 0, dns_query()));
        s.push(raw(100, 500_000, web()));
        s.push(raw(101, 0, dns_query()));
        s
    }

    /// Segment TCP avec numéro de séquence choisi, de A:50000 vers B:80 (ou l'inverse).
    fn segment(from_a: bool, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let (src, dst, sport, dport) = if from_a { (A, B, 50000u16, 80u16) } else { (B, A, 80, 50000) };
        let mut t = Vec::new();
        t.extend(sport.to_be_bytes());
        t.extend(dport.to_be_bytes());
        t.extend(seq.to_be_bytes());
        t.extend(0u32.to_be_bytes());
        t.extend([0x50, flags]);
        t.extend(64240u16.to_be_bytes());
        t.extend([0, 0, 0, 0]);
        t.extend(payload);
        eth(0x0800, &ipv4(6, src, dst, &t))
    }

    fn follow_rows(detail: &LiveDetail) -> Option<&LiveSection> {
        detail.sections.iter().find(|s| s.title == "Suivre le flux TCP")
    }

    #[test]
    fn a_packet_detail_follows_the_whole_tcp_stream() {
        let s = Store::new(1);
        s.push(raw(10, 0, segment(true, 100, 0x02, b"")));
        s.push(raw(10, 1, segment(false, 900, 0x12, b"")));
        s.push(raw(10, 2, segment(true, 101, 0x18, b"GET /index HTTP/1.1\r\nHost: exemple.fr\r\n\r\n")));
        s.push(raw(10, 3, segment(false, 901, 0x18, b"HTTP/1.1 200 OK\r\n\r\nbonjour")));
        for no in [3, 4] {
            let detail = s.detail(no).unwrap();
            let section = follow_rows(&detail).unwrap_or_else(|| panic!("section absente pour le paquet {no}"));
            let all: String = section.rows.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
            assert!(all.contains("192.168.1.10:50000 ⇄ 93.184.216.34:80 (4 paquet(s)"), "{all}");
            assert!(all.contains("GET /index HTTP/1.1\nHost: exemple.fr"), "{all}");
            assert!(all.contains("HTTP/1.1 200 OK\n\nbonjour"), "{all}");
            assert!(all.contains("Client → serveur (93.184.216.34:80)") && all.contains("Serveur → client (192.168.1.10:50000)"));
        }
        // Chaque paquet de la conversation, poignée de main comprise, mène au même flux.
        assert!(follow_rows(&s.detail(1).unwrap()).is_some());
        // Une poignée de main seule ne montre rien à suivre ; un paquet UDP non plus.
        let handshake = Store::new(1);
        handshake.push(raw(10, 0, segment(true, 100, 0x02, b"")));
        handshake.push(raw(10, 1, segment(false, 900, 0x12, b"")));
        assert!(follow_rows(&handshake.detail(1).unwrap()).is_none());
        let udp_only = filled();
        assert!(follow_rows(&udp_only.detail(1).unwrap()).is_none());
    }

    #[test]
    fn a_missing_part_of_the_stream_is_announced() {
        let s = Store::new(1);
        s.push(raw(10, 0, segment(true, 100, 0x02, b"")));
        s.push(raw(10, 1, segment(true, 101, 0x18, b"debut")));
        s.push(raw(10, 2, segment(true, 120, 0x18, b"fin")));
        let detail = s.detail(2).unwrap();
        let section = follow_rows(&detail).unwrap();
        assert!(section.rows.iter().any(|(k, v)| k == "Attention" && v.starts_with("14 octet(s) manquent")), "{:?}", section.rows);
    }

    #[test]
    fn the_summary_lists_anomalies_only_when_there_are_some() {
        let quiet = filled().summary(&Filter::parse("").unwrap(), "test");
        assert!(quiet.table.iter().any(|e| e.label == "Anomalies détectées" && e.value == "aucune"));
        assert!(!quiet.text.contains("Anomalies détectées"));
        let s = Store::new(1);
        for port in 1..=16u16 {
            let mut t = Vec::new();
            t.extend(40000u16.to_be_bytes());
            t.extend(port.to_be_bytes());
            t.extend(1u32.to_be_bytes());
            t.extend(0u32.to_be_bytes());
            t.extend([0x50, 0x02]);
            t.extend(1000u16.to_be_bytes());
            t.extend([0, 0, 0, 0]);
            s.push(raw(5, u32::from(port), eth(0x0800, &ipv4(6, A, B, &t))));
        }
        let scan = s.summary(&Filter::parse("").unwrap(), "test");
        assert!(scan.table.iter().any(|e| e.label == "Anomalies détectées" && e.value.starts_with("1 ")), "{:?}", scan.table);
        assert!(scan.text.starts_with("Anomalies détectées (indices à vérifier, pas des preuves) :\n- [Élevé] Balayage de ports"), "{}", scan.text);
        assert!(scan.text.contains("Aucun nom de site vu"), "la liste des noms reste présente");
    }

    #[test]
    fn poll_returns_only_what_is_new_and_honours_the_filter() {
        let s = filled();
        let all = s.poll(0, &Filter::parse("").unwrap());
        assert_eq!(all.rows.len(), 3);
        assert_eq!(all.cursor, 3);
        assert_eq!(all.rows[1][1], "0.500000");
        let again = s.poll(all.cursor, &Filter::parse("").unwrap());
        assert!(again.rows.is_empty());
        assert_eq!(again.cursor, 3);
        let dns = s.poll(0, &Filter::parse("dns").unwrap());
        assert_eq!(dns.rows.len(), 2);
        assert_eq!(dns.rows[0][0], "1");
        s.push(raw(102, 0, web()));
        assert_eq!(s.poll(3, &Filter::parse("").unwrap()).rows.len(), 1);
    }

    #[test]
    fn memory_is_bounded_and_cursor_survives_eviction() {
        let s = Store::new(1);
        for i in 0..(MAX_PACKETS as i64 + 10) {
            s.push(raw(i, 0, web()));
        }
        let (total, _, kept) = s.counters();
        assert_eq!(total, MAX_PACKETS as u64 + 10);
        assert_eq!(kept, MAX_PACKETS);
        let p = s.poll(0, &Filter::parse("").unwrap());
        assert_eq!(p.rows.first().unwrap()[0], "11");
        assert!(s.detail(1).is_none());
        assert!(s.detail(11).is_some());
    }

    #[test]
    fn detail_explains_and_dumps_bytes() {
        let s = filled();
        let d = s.detail(1).unwrap();
        assert!(d.explain.contains("example.com"), "{}", d.explain);
        assert!(d.sections.iter().any(|x| x.title.contains("Trame")));
        assert!(d.hex.contains("0000"));
        assert!(s.detail(99).is_none());
    }

    #[test]
    fn clear_resets_numbering() {
        let s = filled();
        s.clear();
        assert_eq!(s.counters(), (0, 0, 0));
        s.push(raw(5, 0, web()));
        assert_eq!(s.poll(0, &Filter::parse("").unwrap()).rows[0][0], "1");
    }

    #[test]
    fn summary_lists_names_and_conversations() {
        let s = filled();
        let out = s.summary(&Filter::parse("").unwrap(), "test");
        let json = serde_json::to_string(&out).unwrap();
        assert!(json.contains("example.com"), "{json}");
        assert!(json.contains("192.168.1.10"));
    }

    #[test]
    fn export_writes_pcap_and_csv_and_refuses_empty_selections() {
        let s = filled();
        let dir = std::env::temp_dir().join(format!("mt-pc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pcap = s.export("pcap", &Filter::parse("").unwrap(), dir.join("t").to_str().unwrap()).unwrap();
        assert!(pcap.ends_with("t.pcap"));
        let bytes = std::fs::read(&pcap).unwrap();
        assert_eq!(&bytes[..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        let csv = s.export("csv", &Filter::parse("dns").unwrap(), dir.join("t.csv").to_str().unwrap()).unwrap();
        let text = std::fs::read_to_string(&csv).unwrap();
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.contains("example.com"));
        assert!(s.export("csv", &Filter::parse("icmp").unwrap(), dir.join("x").to_str().unwrap()).is_err());
        assert!(s.export("docx", &Filter::parse("").unwrap(), dir.join("x").to_str().unwrap()).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
