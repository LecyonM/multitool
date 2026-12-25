//! Le sous-ensemble de l'encodage BER dont SNMP v1 et v2c a besoin : entiers, chaînes, OID, compteurs, et les messages
//! (`GET`, `GETNEXT`, `GETBULK`, réponses). Tout est lu avec contrôle des tailles : un paquet malformé donne une erreur, jamais un panic.

use std::fmt;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Identifiant d'objet (« 1.3.6.1.2.1.1.1.0 »).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    /// Lit des nombres séparés par des points (le point initial est toléré).
    pub fn parse(text: &str) -> Result<Oid, String> {
        let bad = || tf!("OID invalide : « {} » (attendu : des nombres séparés par des points, ex. 1.3.6.1.2.1.1.1.0)", "invalid OID: “{}” (expected: numbers separated by dots, e.g. 1.3.6.1.2.1.1.1.0)", text.trim());
        let body = text.trim().trim_start_matches('.');
        let arcs = body.split('.').map(|part| part.trim().parse::<u32>().map_err(|_| bad())).collect::<Result<Vec<u32>, String>>()?;
        if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
            return Err(bad());
        }
        Ok(Oid(arcs))
    }

    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// Cet OID suivi d'un nombre (colonne, indice…).
    pub fn child(&self, arc: u32) -> Oid {
        let mut arcs = self.0.clone();
        arcs.push(arc);
        Oid(arcs)
    }

    /// Les nombres qui suivent `prefix` (vide si ce n'est pas un préfixe).
    pub fn suffix_after(&self, prefix: &Oid) -> &[u32] {
        if self.starts_with(prefix) {
            &self.0[prefix.0.len()..]
        } else {
            &[]
        }
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = self.0.iter().map(u32::to_string).collect();
        f.write_str(&parts.join("."))
    }
}

/// Valeur d'une variable.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Integer(i64),
    Text(Vec<u8>),
    Null,
    Oid(Oid),
    Ip([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl Value {
    /// Vrai pour les trois « valeurs d'absence » de SNMP v2c.
    pub fn is_missing(&self) -> bool {
        matches!(self, Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView)
    }

    /// Valeur numérique (entier, compteur, jauge, durée), si c'en est une.
    pub fn number(&self) -> Option<u64> {
        match self {
            Value::Integer(n) => u64::try_from(*n).ok(),
            Value::Counter32(n) | Value::Gauge32(n) | Value::TimeTicks(n) => Some(u64::from(*n)),
            Value::Counter64(n) => Some(*n),
            _ => None,
        }
    }

    /// Entier signé (les niveaux d'encre valent −1, −2 ou −3 pour dire « inconnu »).
    pub fn signed(&self) -> Option<i64> {
        match self {
            Value::Integer(n) => Some(*n),
            other => other.number().and_then(|n| i64::try_from(n).ok()),
        }
    }

    /// Octets d'une chaîne (ou d'un type opaque).
    pub fn bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Text(b) | Value::Opaque(b) => Some(b),
            _ => None,
        }
    }
}

/// Type de message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Get,
    GetNext,
    GetBulk,
    Response,
}

impl Kind {
    fn tag(self) -> u8 {
        match self {
            Kind::Get => 0xa0,
            Kind::GetNext => 0xa1,
            Kind::Response => 0xa2,
            Kind::GetBulk => 0xa5,
        }
    }

    fn from_tag(tag: u8) -> Option<Kind> {
        Some(match tag {
            0xa0 => Kind::Get,
            0xa1 => Kind::GetNext,
            0xa2 => Kind::Response,
            0xa5 => Kind::GetBulk,
            _ => return None,
        })
    }
}

/// Corps d'un message. Pour `GetBulk`, `error_status` porte « non-repeaters » et `error_index` « max-repetitions ».
#[derive(Debug, Clone, PartialEq)]
pub struct Pdu {
    pub kind: Kind,
    pub request_id: i32,
    pub error_status: i64,
    pub error_index: i64,
    pub bindings: Vec<(Oid, Value)>,
}

/// Message complet : version (0 = v1, 1 = v2c), communauté, corps.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub version: i64,
    pub community: Vec<u8>,
    pub pdu: Pdu,
}

const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT_ID: u8 = 0x06;
const SEQUENCE: u8 = 0x30;

// ───────────────────────── encodage ─────────────────────────

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n <= 0xff => out.extend_from_slice(&[0x81, n as u8]),
        n if n <= 0xffff => out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]),
        n => out.extend_from_slice(&[0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// Entier signé en complément à deux, sur le moins d'octets possible.
fn signed_content(value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 && ((bytes[start] == 0x00 && bytes[start + 1] & 0x80 == 0) || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0)) {
        start += 1;
    }
    bytes[start..].to_vec()
}

/// Entier non signé : un octet 0 est ajouté devant si le premier bit est levé.
fn unsigned_content(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
    let mut out = Vec::new();
    if bytes[first] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&bytes[first..]);
    out
}

fn oid_content(oid: &Oid) -> Vec<u8> {
    let arcs = &oid.0;
    let mut subs: Vec<u32> = Vec::new();
    if arcs.len() >= 2 {
        subs.push(arcs[0] * 40 + arcs[1]);
        subs.extend_from_slice(&arcs[2..]);
    } else if let Some(first) = arcs.first() {
        subs.push(first * 40);
    }
    let mut out = Vec::new();
    for sub in subs {
        let mut chunk = vec![(sub & 0x7f) as u8];
        let mut rest = sub >> 7;
        while rest > 0 {
            chunk.push((rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        chunk.reverse();
        out.extend_from_slice(&chunk);
    }
    out
}

fn encode_value(value: &Value) -> Vec<u8> {
    match value {
        Value::Integer(n) => tlv(INTEGER, &signed_content(*n)),
        Value::Text(b) => tlv(OCTET_STRING, b),
        Value::Null => tlv(NULL, &[]),
        Value::Oid(o) => tlv(OBJECT_ID, &oid_content(o)),
        Value::Ip(a) => tlv(0x40, a),
        Value::Counter32(n) => tlv(0x41, &unsigned_content(u64::from(*n))),
        Value::Gauge32(n) => tlv(0x42, &unsigned_content(u64::from(*n))),
        Value::TimeTicks(n) => tlv(0x43, &unsigned_content(u64::from(*n))),
        Value::Opaque(b) => tlv(0x44, b),
        Value::Counter64(n) => tlv(0x46, &unsigned_content(*n)),
        Value::NoSuchObject => tlv(0x80, &[]),
        Value::NoSuchInstance => tlv(0x81, &[]),
        Value::EndOfMibView => tlv(0x82, &[]),
    }
}

impl Message {
    pub fn encode(&self) -> Vec<u8> {
        let mut bindings = Vec::new();
        for (oid, value) in &self.pdu.bindings {
            let mut pair = tlv(OBJECT_ID, &oid_content(oid));
            pair.extend(encode_value(value));
            bindings.extend(tlv(SEQUENCE, &pair));
        }
        let mut pdu = tlv(INTEGER, &signed_content(i64::from(self.pdu.request_id)));
        pdu.extend(tlv(INTEGER, &signed_content(self.pdu.error_status)));
        pdu.extend(tlv(INTEGER, &signed_content(self.pdu.error_index)));
        pdu.extend(tlv(SEQUENCE, &bindings));
        let mut body = tlv(INTEGER, &signed_content(self.version));
        body.extend(tlv(OCTET_STRING, &self.community));
        body.extend(tlv(self.pdu.kind.tag(), &pdu));
        tlv(SEQUENCE, &body)
    }

    pub fn decode(data: &[u8]) -> Result<Message, String> {
        let mut outer = Reader::new(data);
        let body = outer.expect(SEQUENCE)?;
        let mut reader = Reader::new(body);
        let version = reader.integer()?;
        let community = reader.expect(OCTET_STRING)?.to_vec();
        let (tag, content) = reader.next()?;
        let kind = Kind::from_tag(tag).ok_or_else(|| tf!("type de message inconnu (0x{tag:02x})", "unknown message type (0x{tag:02x})"))?;
        Ok(Message { version, community, pdu: decode_pdu(kind, content)? })
    }
}

// ───────────────────────── décodage ─────────────────────────

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    fn done(&self) -> bool {
        self.data.is_empty()
    }

    /// Lit le prochain élément : son type et son contenu.
    fn next(&mut self) -> Result<(u8, &'a [u8]), String> {
        let short = || tr("message tronqué", "truncated message").to_string();
        let (&tag, rest) = self.data.split_first().ok_or_else(short)?;
        let (&first, rest) = rest.split_first().ok_or_else(short)?;
        let (len, rest) = if first < 0x80 {
            (usize::from(first), rest)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 || rest.len() < count {
                return Err(tr("longueur invalide", "invalid length").into());
            }
            (rest[..count].iter().fold(0usize, |acc, b| (acc << 8) | usize::from(*b)), &rest[count..])
        };
        if len > rest.len() {
            return Err(short());
        }
        self.data = &rest[len..];
        Ok((tag, &rest[..len]))
    }

    fn expect(&mut self, tag: u8) -> Result<&'a [u8], String> {
        let (found, content) = self.next()?;
        if found == tag {
            Ok(content)
        } else {
            Err(tf!("élément inattendu (0x{found:02x} au lieu de 0x{tag:02x})", "unexpected element (0x{found:02x} instead of 0x{tag:02x})"))
        }
    }

    fn integer(&mut self) -> Result<i64, String> {
        signed_value(self.expect(INTEGER)?)
    }
}

fn signed_value(bytes: &[u8]) -> Result<i64, String> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(tr("entier invalide", "invalid integer").into());
    }
    let mut value: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for b in bytes {
        value = (value << 8) | i64::from(*b);
    }
    Ok(value)
}

fn unsigned_value(bytes: &[u8], max_bytes: usize) -> Result<u64, String> {
    let trimmed = match bytes {
        [0, rest @ ..] if !rest.is_empty() => rest,
        other => other,
    };
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        return Err(tr("compteur invalide", "invalid counter").into());
    }
    Ok(trimmed.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b)))
}

fn oid_value(bytes: &[u8]) -> Result<Oid, String> {
    if bytes.is_empty() {
        return Err(tr("OID vide", "empty OID").into());
    }
    let mut subs: Vec<u32> = Vec::new();
    let mut current: u64 = 0;
    for (i, b) in bytes.iter().enumerate() {
        current = (current << 7) | u64::from(b & 0x7f);
        if current > u64::from(u32::MAX) {
            return Err(tr("OID trop grand", "OID too large").into());
        }
        if b & 0x80 == 0 {
            subs.push(current as u32);
            current = 0;
        } else if i == bytes.len() - 1 {
            return Err(tr("OID tronqué", "truncated OID").into());
        }
    }
    let first = subs[0];
    let mut arcs = if first < 40 {
        vec![0, first]
    } else if first < 80 {
        vec![1, first - 40]
    } else {
        vec![2, first - 80]
    };
    arcs.extend_from_slice(&subs[1..]);
    Ok(Oid(arcs))
}

fn decode_value(tag: u8, content: &[u8]) -> Result<Value, String> {
    Ok(match tag {
        INTEGER => Value::Integer(signed_value(content)?),
        OCTET_STRING => Value::Text(content.to_vec()),
        NULL => Value::Null,
        OBJECT_ID => Value::Oid(oid_value(content)?),
        0x40 => Value::Ip(<[u8; 4]>::try_from(content).map_err(|_| tr("adresse IP invalide", "invalid IP address").to_string())?),
        0x41 => Value::Counter32(unsigned_value(content, 4)? as u32),
        0x42 => Value::Gauge32(unsigned_value(content, 4)? as u32),
        0x43 => Value::TimeTicks(unsigned_value(content, 4)? as u32),
        0x44 => Value::Opaque(content.to_vec()),
        0x46 => Value::Counter64(unsigned_value(content, 8)?),
        0x80 => Value::NoSuchObject,
        0x81 => Value::NoSuchInstance,
        0x82 => Value::EndOfMibView,
        other => return Err(tf!("type de valeur inconnu (0x{other:02x})", "unknown value type (0x{other:02x})")),
    })
}

fn decode_pdu(kind: Kind, content: &[u8]) -> Result<Pdu, String> {
    let mut reader = Reader::new(content);
    let request_id = i32::try_from(reader.integer()?).map_err(|_| tr("identifiant de requête hors limites", "request identifier out of range").to_string())?;
    let error_status = reader.integer()?;
    let error_index = reader.integer()?;
    let mut list = Reader::new(reader.expect(SEQUENCE)?);
    let mut bindings = Vec::new();
    while !list.done() {
        let mut pair = Reader::new(list.expect(SEQUENCE)?);
        let oid = oid_value(pair.expect(OBJECT_ID)?)?;
        let (tag, value) = pair.next()?;
        bindings.push((oid, decode_value(tag, value)?));
    }
    Ok(Pdu { kind, request_id, error_status, error_index, bindings })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid(text: &str) -> Oid {
        Oid::parse(text).unwrap()
    }

    #[test]
    fn oids_are_parsed_and_printed() {
        assert_eq!(oid("1.3.6.1.2.1.1.1.0").to_string(), "1.3.6.1.2.1.1.1.0");
        assert_eq!(oid(".1.3.6.1").0, vec![1, 3, 6, 1]);
        assert_eq!(oid(" 1.3.6.1.4.1.9 ").0.len(), 7);
        for bad in ["", "1", "a.b", "1..3", "3.1", "1.40", "1.3.-1", "1.3.99999999999"] {
            assert!(Oid::parse(bad).is_err(), "{bad}");
        }
        assert!(oid("1.3.6.1.2.1.1.1.0").starts_with(&oid("1.3.6.1.2.1.1")));
        assert!(!oid("1.3.6.1.2.1.2").starts_with(&oid("1.3.6.1.2.1.1")));
        assert_eq!(oid("1.3.6.1.2.1.2.2.1.2.7").suffix_after(&oid("1.3.6.1.2.1.2.2.1")), &[2, 7]);
        assert!(oid("1.3.6").suffix_after(&oid("1.3.6.1")).is_empty());
        assert!(oid("1.3.6.1.2") < oid("1.3.6.1.10"), "l'ordre est numérique, pas alphabétique");
    }

    #[test]
    fn integers_use_the_shortest_twos_complement_form() {
        for (n, bytes) in [(0i64, vec![0x00]), (127, vec![0x7f]), (128, vec![0x00, 0x80]), (-1, vec![0xff]), (-128, vec![0x80]), (-129, vec![0xff, 0x7f]), (256, vec![0x01, 0x00])] {
            assert_eq!(signed_content(n), bytes, "{n}");
            assert_eq!(signed_value(&bytes).unwrap(), n);
        }
        assert_eq!(signed_value(&signed_content(i64::MIN)).unwrap(), i64::MIN);
        assert_eq!(signed_value(&signed_content(i64::MAX)).unwrap(), i64::MAX);
        assert_eq!(unsigned_content(0), vec![0]);
        assert_eq!(unsigned_content(255), vec![0, 255]);
        assert_eq!(unsigned_content(u64::from(u32::MAX)), vec![0, 255, 255, 255, 255]);
        assert_eq!(unsigned_value(&unsigned_content(u64::MAX), 8).unwrap(), u64::MAX);
        assert!(unsigned_value(&[1, 0, 0, 0, 0, 0], 4).is_err());
        assert!(signed_value(&[]).is_err());
    }

    #[test]
    fn a_known_get_request_encodes_to_the_expected_bytes() {
        // snmpget -v2c -c public host 1.3.6.1.2.1.1.1.0, avec l'identifiant de requête 1
        let message = Message { version: 1, community: b"public".to_vec(), pdu: Pdu { kind: Kind::Get, request_id: 1, error_status: 0, error_index: 0, bindings: vec![(oid("1.3.6.1.2.1.1.1.0"), Value::Null)] } };
        let expected = [
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ];
        assert_eq!(message.encode(), expected);
        assert_eq!(Message::decode(&expected).unwrap(), message);
    }

    #[test]
    fn every_value_type_survives_a_round_trip() {
        let values = vec![
            Value::Integer(-42),
            Value::Integer(70_000),
            Value::Text(b"Switch 48 ports".to_vec()),
            Value::Text(Vec::new()),
            Value::Null,
            Value::Oid(oid("1.3.6.1.4.1.9.1.1208")),
            Value::Ip([192, 168, 1, 254]),
            Value::Counter32(u32::MAX),
            Value::Gauge32(1_000_000_000),
            Value::TimeTicks(123_456_789),
            Value::Opaque(vec![1, 2, 3]),
            Value::Counter64(u64::MAX),
            Value::NoSuchObject,
            Value::NoSuchInstance,
            Value::EndOfMibView,
        ];
        let bindings: Vec<(Oid, Value)> = values.into_iter().enumerate().map(|(i, v)| (oid("1.3.6.1.2.1.1").child(i as u32 + 1), v)).collect();
        for kind in [Kind::Get, Kind::GetNext, Kind::GetBulk, Kind::Response] {
            let message = Message { version: 1, community: b"secret".to_vec(), pdu: Pdu { kind, request_id: -123_456, error_status: 0, error_index: 0, bindings: bindings.clone() } };
            assert_eq!(Message::decode(&message.encode()).unwrap(), message, "{kind:?}");
        }
    }

    #[test]
    fn large_oids_and_long_messages_use_multi_byte_forms() {
        let big = oid("1.3.6.1.4.1.2636.3.1.13.1.5.2097152");
        assert_eq!(oid_value(&oid_content(&big)).unwrap(), big);
        let long = Value::Text(vec![b'x'; 70_000]);
        let message = Message { version: 0, community: vec![b'c'; 200], pdu: Pdu { kind: Kind::Response, request_id: 7, error_status: 0, error_index: 0, bindings: vec![(big, long)] } };
        let bytes = message.encode();
        assert!(bytes.len() > 70_000);
        assert_eq!(Message::decode(&bytes).unwrap(), message);
        assert_eq!(oid_value(&oid_content(&oid("2.999.3"))).unwrap(), oid("2.999.3"), "le premier nombre peut dépasser 127");
    }

    #[test]
    fn malformed_packets_are_errors_not_panics() {
        let good = Message { version: 1, community: b"public".to_vec(), pdu: Pdu { kind: Kind::Response, request_id: 9, error_status: 0, error_index: 0, bindings: vec![(oid("1.3.6.1.2.1.1.5.0"), Value::Text(b"routeur".to_vec()))] } }.encode();
        assert!(Message::decode(&good).is_ok());
        // tout préfixe tronqué est refusé
        for cut in 0..good.len() {
            assert!(Message::decode(&good[..cut]).is_err(), "coupé à {cut}");
        }
        // un octet changé n'a jamais le droit de faire paniquer
        for i in 0..good.len() {
            for value in [0x00u8, 0x7f, 0x80, 0x84, 0xff] {
                let mut copy = good.clone();
                copy[i] = value;
                let _ = Message::decode(&copy);
            }
        }
        assert!(Message::decode(&[]).is_err());
        assert!(Message::decode(&[0x30, 0x80]).is_err(), "longueur indéfinie refusée");
        assert!(Message::decode(&[0x30, 0x85, 1, 2, 3, 4, 5]).is_err(), "longueur de 5 octets refusée");
        assert!(Message::decode(&[0x04, 0x00]).is_err(), "pas une séquence");
        assert!(Message::decode(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_err(), "longueur énorme sans contenu");
    }

    #[test]
    fn value_helpers_answer_by_type() {
        assert!(Value::EndOfMibView.is_missing() && Value::NoSuchObject.is_missing() && Value::NoSuchInstance.is_missing());
        assert!(!Value::Null.is_missing());
        assert_eq!(Value::Counter32(5).number(), Some(5));
        assert_eq!(Value::Integer(-3).number(), None);
        assert_eq!(Value::Integer(-3).signed(), Some(-3));
        assert_eq!(Value::Counter64(u64::MAX).signed(), None);
        assert_eq!(Value::Text(b"a".to_vec()).bytes(), Some(&b"a"[..]));
        assert_eq!(Value::Integer(1).bytes(), None);
    }
}
