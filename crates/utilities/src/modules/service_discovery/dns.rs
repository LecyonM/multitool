//! Messages DNS multicast (mDNS, RFC 6762) : construction des questions et lecture des réponses.
//!
//! Écrit à part de « Requêtes DNS détaillées » : ici on lit **toutes** les sections (réponses, autorité, compléments, car les
//! appareils glissent l'adresse et le port dans les compléments), les noms gardent leurs étiquettes séparées (un nom d'appareil
//! peut contenir un point) et un paquet altéré donne une erreur, jamais un panic.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;

/// Enregistrements lus au plus dans un paquet (un paquet UDP n'en contient jamais autant : c'est un garde-fou).
const MAX_RECORDS: usize = 600;
/// Longueur maximale d'une valeur de texte gardée (le reste est coupé).
const MAX_TEXT: usize = 160;

/// Un nom DNS : une liste d'étiquettes, comparée sans tenir compte des majuscules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(Vec<String>);

impl Name {
    pub fn parse(text: &str) -> Name {
        Name(text.trim_end_matches('.').split('.').filter(|l| !l.is_empty()).map(str::to_string).collect())
    }

    #[cfg(test)]
    pub fn from_labels(labels: Vec<String>) -> Name {
        Name(labels)
    }

    pub fn labels(&self) -> &[String] {
        &self.0
    }

    /// Clé de comparaison : étiquettes en minuscules, points des étiquettes protégés (`\.`).
    pub fn key(&self) -> String {
        self.0.iter().map(|l| l.to_lowercase().replace('.', "\\.")).collect::<Vec<_>>().join(".")
    }

    /// Texte lisible du nom complet (`Mon imprimante._ipp._tcp.local`).
    pub fn dotted(&self) -> String {
        self.0.join(".")
    }

    /// Nom sans le suffixe `local` final (`_ipp._tcp`), ou `None` s'il n'est pas dans `.local`.
    pub fn without_local(&self) -> Option<Name> {
        let (last, rest) = self.0.split_last()?;
        last.eq_ignore_ascii_case("local").then(|| Name(rest.to_vec()))
    }

    /// Un nom de type de service : `_ipp._tcp` ou `_matterc._udp` (deux étiquettes dont la seconde est le protocole).
    pub fn is_service_type(&self) -> bool {
        match self.0.as_slice() {
            [service, proto] => service.starts_with('_') && (proto.eq_ignore_ascii_case("_tcp") || proto.eq_ignore_ascii_case("_udp")),
            _ => false,
        }
    }

    /// Pour `Instance._type._tcp.local` : l'instance et le type de service.
    pub fn split_instance(&self) -> Option<(String, Name)> {
        let bare = self.without_local()?;
        if bare.0.len() < 3 {
            return None;
        }
        let n = bare.0.len();
        let kind = Name(bare.0[n - 2..].to_vec());
        kind.is_service_type().then(|| (bare.0[..n - 2].join("."), kind))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(Name),
    Srv { port: u16, target: Name },
    Txt(Vec<(String, String)>),
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub ttl: u32,
    pub data: Data,
}

/// Un paquet lu : son indicateur « réponse » et tous ses enregistrements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub is_response: bool,
    pub records: Vec<Record>,
}

/// Paquet de questions mDNS. `unicast` demande une réponse envoyée directement à l'émetteur (bit « QU »).
pub fn build_query(questions: &[(Name, u16)], unicast: bool) -> Vec<u8> {
    let mut packet = Vec::with_capacity(32 * questions.len() + 12);
    packet.extend_from_slice(&[0, 0, 0, 0]); // identifiant 0 et drapeaux 0 (requête standard)
    packet.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[0; 6]);
    for (name, kind) in questions {
        write_name(&mut packet, name);
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&(if unicast { 0x8001u16 } else { 1 }).to_be_bytes());
    }
    packet
}

fn write_name(packet: &mut Vec<u8>, name: &Name) {
    for label in name.labels() {
        let bytes = label.as_bytes();
        let bytes = &bytes[..bytes.len().min(63)];
        packet.push(bytes.len() as u8);
        packet.extend_from_slice(bytes);
    }
    packet.push(0);
}

/// Lit un nom (avec pointeurs de compression) à partir de `at` ; renvoie le nom et la position qui suit.
fn read_name(data: &[u8], mut at: usize) -> Result<(Name, usize), ()> {
    let mut labels: Vec<String> = Vec::new();
    let mut next = None;
    let mut total = 0usize;
    for _ in 0..128 {
        let len = *data.get(at).ok_or(())? as usize;
        if len == 0 {
            return Ok((Name(labels), next.unwrap_or(at + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let low = *data.get(at + 1).ok_or(())? as usize;
            next.get_or_insert(at + 2);
            at = ((len & 0x3f) << 8) | low;
            continue;
        }
        if len & 0xc0 != 0 {
            return Err(()); // types d'étiquettes inconnus
        }
        total += len + 1;
        if total > 255 {
            return Err(());
        }
        labels.push(String::from_utf8_lossy(data.get(at + 1..at + 1 + len).ok_or(())?).into_owned());
        at += 1 + len;
    }
    Err(()) // boucle de pointeurs
}

fn read_txt(r: &[u8]) -> Result<Vec<(String, String)>, ()> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < r.len() {
        let n = r[i] as usize;
        let item = r.get(i + 1..i + 1 + n).ok_or(())?;
        i += 1 + n;
        if item.is_empty() {
            continue;
        }
        let (key, value) = match item.iter().position(|b| *b == b'=') {
            Some(p) => (&item[..p], &item[p + 1..]),
            None => (item, &item[..0]),
        };
        let mut value = String::from_utf8_lossy(value).into_owned();
        if value.chars().count() > MAX_TEXT {
            value = value.chars().take(MAX_TEXT).collect::<String>() + "…";
        }
        out.push((String::from_utf8_lossy(key).to_lowercase(), value));
    }
    Ok(out)
}

fn read_data(data: &[u8], kind: u16, at: usize, len: usize) -> Result<Data, ()> {
    let r = data.get(at..at + len).ok_or(())?;
    Ok(match kind {
        TYPE_A if len == 4 => Data::A(Ipv4Addr::new(r[0], r[1], r[2], r[3])),
        TYPE_AAAA if len == 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(r);
            Data::Aaaa(Ipv6Addr::from(octets))
        }
        TYPE_PTR => Data::Ptr(read_name(data, at)?.0),
        TYPE_SRV if len >= 7 => Data::Srv { port: u16::from_be_bytes([r[4], r[5]]), target: read_name(data, at + 6)?.0 },
        TYPE_TXT => Data::Txt(read_txt(r)?),
        _ => Data::Other,
    })
}

/// Lit un paquet mDNS. Erreur si l'en-tête ou un enregistrement est tronqué ou incohérent.
pub fn parse(data: &[u8]) -> Result<Message, ()> {
    if data.len() < 12 {
        return Err(());
    }
    let count = |i: usize| u16::from_be_bytes([data[i], data[i + 1]]) as usize;
    let (questions, answers, authority, additional) = (count(4), count(6), count(8), count(10));
    let mut at = 12;
    for _ in 0..questions {
        at = read_name(data, at)?.1 + 4;
        if at > data.len() {
            return Err(());
        }
    }
    let mut records = Vec::new();
    for _ in 0..(answers + authority + additional).min(MAX_RECORDS) {
        let (name, p) = read_name(data, at)?;
        let head = data.get(p..p + 10).ok_or(())?;
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let ttl = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        records.push(Record { name, ttl, data: read_data(data, kind, p + 10, len)? });
        at = p + 10 + len;
    }
    Ok(Message { is_response: data[2] & 0x80 != 0, records })
}

/// Fabrication de réponses pour les essais (les faux appareils des tests).
#[cfg(test)]
pub mod testing {
    use super::*;

    /// Un enregistrement à écrire ; les noms sont écrits sans compression (le lecteur doit aussi la comprendre : voir `compressed_response`).
    pub enum Rr {
        A(&'static str, [u8; 4]),
        Aaaa(&'static str, [u8; 16]),
        Ptr(&'static str, &'static str),
        Srv(&'static str, u16, &'static str),
        Txt(&'static str, &'static [&'static str]),
    }

    pub fn response(answers: &[Rr], additional: &[Rr]) -> Vec<u8> {
        let mut packet = vec![0, 0, 0x84, 0, 0, 0];
        packet.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&(additional.len() as u16).to_be_bytes());
        for rr in answers.iter().chain(additional) {
            write_rr(&mut packet, rr);
        }
        packet
    }

    fn write_rr(packet: &mut Vec<u8>, rr: &Rr) {
        let (name, kind, data): (&str, u16, Vec<u8>) = match rr {
            Rr::A(n, ip) => (n, TYPE_A, ip.to_vec()),
            Rr::Aaaa(n, ip) => (n, TYPE_AAAA, ip.to_vec()),
            Rr::Ptr(n, target) => (n, TYPE_PTR, name_bytes(target)),
            Rr::Srv(n, port, target) => {
                let mut d = vec![0, 0, 0, 0];
                d.extend_from_slice(&port.to_be_bytes());
                d.extend(name_bytes(target));
                (n, TYPE_SRV, d)
            }
            Rr::Txt(n, items) => (n, TYPE_TXT, items.iter().flat_map(|i| std::iter::once(i.len() as u8).chain(i.bytes())).collect()),
        };
        write_name(packet, &Name::parse(name));
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&0x8001u16.to_be_bytes()); // drapeau « vider le cache » + classe IN
        packet.extend_from_slice(&120u32.to_be_bytes());
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        packet.extend(data);
    }

    fn name_bytes(text: &str) -> Vec<u8> {
        let mut out = Vec::new();
        write_name(&mut out, &Name::parse(text));
        out
    }

    /// Quelles questions un paquet pose-t-il ? `(nom en minuscules, type)`.
    pub fn questions(data: &[u8]) -> Vec<(String, u16)> {
        let count = u16::from_be_bytes([data[4], data[5]]) as usize;
        let mut at = 12;
        let mut out = Vec::new();
        for _ in 0..count {
            let (name, p) = read_name(data, at).unwrap();
            out.push((name.dotted().to_lowercase(), u16::from_be_bytes([data[p], data[p + 1]])));
            at = p + 4;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn a_query_round_trips_through_the_reader_and_asks_for_unicast_answers() {
        let query = build_query(&[(Name::parse("_services._dns-sd._udp.local"), TYPE_PTR), (Name::parse("Mon Salon.local"), TYPE_A)], true);
        assert_eq!(questions(&query), vec![("_services._dns-sd._udp.local".to_string(), TYPE_PTR), ("mon salon.local".to_string(), TYPE_A)]);
        // Le bit « réponse directe » est la première chose de la classe de la première question.
        let at = 12 + "_services._dns-sd._udp.local".split('.').map(|l| l.len() + 1).sum::<usize>() + 1 + 2;
        assert_eq!(query[at], 0x80);
        assert!(!parse(&query).unwrap().is_response);
    }

    #[test]
    fn a_response_gives_pointers_services_texts_and_addresses() {
        let packet = response(
            &[Rr::Ptr("_ipp._tcp.local", "Bureau.1er étage._ipp._tcp.local")],
            &[
                Rr::Srv("Bureau.1er étage._ipp._tcp.local", 631, "imprimante.local"),
                Rr::Txt("Bureau.1er étage._ipp._tcp.local", &["ty=HP LaserJet", "rp=ipp/print", "Duplex", "adminurl=http://imprimante.local/"]),
                Rr::A("imprimante.local", [192, 168, 1, 40]),
                Rr::Aaaa("imprimante.local", [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            ],
        );
        let message = parse(&packet).unwrap();
        assert!(message.is_response);
        assert_eq!(message.records.len(), 5);
        let Data::Ptr(instance) = &message.records[0].data else { panic!("PTR attendu") };
        let (label, kind) = instance.split_instance().unwrap();
        assert_eq!(label, "Bureau.1er étage"); // le point de l'instance n'est pas pris pour un séparateur
        assert_eq!(kind.dotted(), "_ipp._tcp");
        assert_eq!(message.records[1].data, Data::Srv { port: 631, target: Name::parse("imprimante.local") });
        let Data::Txt(items) = &message.records[2].data else { panic!("TXT attendu") };
        assert_eq!(items[0], ("ty".to_string(), "HP LaserJet".to_string()));
        assert_eq!(items[2], ("duplex".to_string(), String::new()));
        assert_eq!(items[3].1, "http://imprimante.local/"); // un « = » ou « : » dans la valeur reste dans la valeur
        assert_eq!(message.records[3].data, Data::A(Ipv4Addr::new(192, 168, 1, 40)));
        assert!(matches!(message.records[4].data, Data::Aaaa(_)));
    }

    #[test]
    fn compressed_names_are_followed() {
        // En-tête ; une réponse PTR dont le nom de l'instance renvoie par pointeur au nom du type déjà écrit.
        let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let type_at = p.len();
        write_name(&mut p, &Name::parse("_http._tcp.local"));
        p.extend_from_slice(&[0, 12, 0x80, 1, 0, 0, 0, 120]);
        let rdata = [3u8, b'N', b'A', b'S', 0xc0, type_at as u8]; // « NAS » + pointeur vers « _http._tcp.local »
        p.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        p.extend_from_slice(&rdata);
        let message = parse(&p).unwrap();
        let Data::Ptr(instance) = &message.records[0].data else { panic!() };
        assert_eq!(instance.dotted(), "NAS._http._tcp.local");
    }

    #[test]
    fn names_compare_without_case_and_keep_dots_of_labels_apart() {
        assert_eq!(Name::parse("Imprimante.LOCAL").key(), Name::parse("imprimante.local.").key());
        assert_ne!(Name::from_labels(vec!["a.b".into(), "local".into()]).key(), Name::parse("a.b.local").key());
        assert!(Name::parse("_ipp._tcp").is_service_type());
        assert!(!Name::parse("_ipp._tcp.local").is_service_type());
        assert!(!Name::parse("imprimante.local").is_service_type());
        assert_eq!(Name::parse("_ipp._tcp.local").without_local().unwrap().dotted(), "_ipp._tcp");
        assert!(Name::parse("example.com").without_local().is_none());
    }

    #[test]
    fn damaged_packets_are_errors_never_panics() {
        let packet = response(
            &[Rr::Ptr("_http._tcp.local", "Serveur._http._tcp.local")],
            &[Rr::Srv("Serveur._http._tcp.local", 80, "serveur.local"), Rr::Txt("Serveur._http._tcp.local", &["path=/"]), Rr::A("serveur.local", [10, 0, 0, 2])],
        );
        assert!(parse(&packet).is_ok());
        for cut in 0..packet.len() {
            assert!(parse(&packet[..cut]).is_err(), "coupé à {cut}");
        }
        // N'importe quel octet changé : une erreur ou un autre contenu, mais jamais de panic.
        for i in 0..packet.len() {
            for value in [0u8, 0x3f, 0xc0, 0xff] {
                let mut copy = packet.clone();
                copy[i] = value;
                let _ = parse(&copy);
            }
        }
        // Boucle de pointeurs : un nom qui se renvoie à lui-même.
        let mut looping = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        looping.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 1, 0, 0]);
        assert!(parse(&looping).is_err());
        // Des nombres d'enregistrements annoncés énormes sur un paquet minuscule.
        assert!(parse(&[0, 0, 0x84, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_err());
    }

    #[test]
    fn long_texts_are_cut() {
        let long: &'static str = Box::leak(format!("note={}", "x".repeat(240)).into_boxed_str());
        let items: &'static [&'static str] = Box::leak(vec![long].into_boxed_slice());
        let packet = response(&[Rr::Txt("a._x._tcp.local", items)], &[]);
        let Data::Txt(list) = &parse(&packet).unwrap().records[0].data else { panic!() };
        assert!(list[0].1.chars().count() <= MAX_TEXT + 1);
    }
}
