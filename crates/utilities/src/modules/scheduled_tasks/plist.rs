//! Lecture des listes de propriétés d'Apple (`.plist`), en XML ou en binaire (`bplist00`), pour les tâches de launchd.
//!
//! Lecteur volontairement petit et borné : profondeur et nombre d'éléments limités. Un fichier piégé (tableaux emboîtés par
//! dizaines de milliers, éléments qui se référencent en cascade) est refusé au lieu d'épuiser la pile ou la mémoire : sans cela,
//! une seule tâche malveillante suffirait à faire planter l'outil qui la cherche.

use std::collections::BTreeMap;

use quick_xml::events::Event;
use quick_xml::Reader;

const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 50_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Text(String),
    Int(i64),
    Bool(bool),
    Array(Vec<Node>),
    Dict(BTreeMap<String, Node>),
    /// Date, nombre à virgule, données… : sans usage ici.
    Other,
}

impl Node {
    pub fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Node::Dict(map) => map.get(key),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Node::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn int(&self) -> Option<i64> {
        match self {
            Node::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub fn array(&self) -> &[Node] {
        match self {
            Node::Array(items) => items,
            _ => &[],
        }
    }
}

/// Lit un fichier entier ; `None` s'il est abîmé, piégé ou d'un autre format.
pub fn parse(bytes: &[u8]) -> Option<Node> {
    if bytes.starts_with(b"bplist00") {
        Binary::open(bytes)?.root()
    } else {
        xml(String::from_utf8_lossy(bytes).trim_start_matches('\u{feff}'))
    }
}

// ----------------------------------------------------------------------------------------------------------------- XML

/// Un conteneur ouvert, avec la clé en attente de sa valeur pour un dictionnaire.
enum Open {
    Array(Vec<Node>),
    Dict(BTreeMap<String, Node>, Option<String>),
}

/// Entier décimal ou hexadécimal (`0x1F`) ; un nombre hors de portée n'empêche pas de lire le reste du fichier.
fn integer(text: &str) -> Node {
    let hexadecimal = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let value = hexadecimal.map_or_else(|| text.parse().ok(), |digits| i64::from_str_radix(digits, 16).ok());
    value.map_or(Node::Other, Node::Int)
}

fn xml(text: &str) -> Option<Node> {
    let mut reader = Reader::from_str(text);
    let (mut stack, mut root, mut content, mut nodes): (Vec<Open>, Option<Node>, String, usize) = (Vec::new(), None, String::new(), 0);
    loop {
        let event = reader.read_event().ok()?;
        let (name, opens, closes) = match &event {
            Event::Eof => break,
            Event::Start(e) => (e.name().as_ref().to_string(), true, false),
            Event::Empty(e) => (e.name().as_ref().to_string(), true, true),
            Event::End(e) => (e.name().as_ref().to_string(), false, true),
            Event::Text(t) => {
                content.push_str(&t.xml10_content());
                continue;
            }
            Event::CData(t) => {
                content.push_str(&t.xml10_content());
                continue;
            }
            Event::GeneralRef(r) => {
                let resolved = r.resolve_char_ref().ok()?.or_else(|| super::winsched::predefined_entity(&r.xml10_content()));
                content.push(resolved?);
                continue;
            }
            _ => continue,
        };
        if opens {
            content.clear();
            nodes += 1;
            match name.as_str() {
                "array" => stack.push(Open::Array(Vec::new())),
                "dict" => stack.push(Open::Dict(BTreeMap::new(), None)),
                _ => {}
            }
            if stack.len() > MAX_DEPTH || nodes > MAX_NODES {
                return None;
            }
        }
        if !closes || name == "plist" {
            continue;
        }
        let value = match name.as_str() {
            "key" => {
                let Some(Open::Dict(_, key)) = stack.last_mut() else { return None };
                *key = Some(std::mem::take(&mut content));
                continue;
            }
            "string" => Node::Text(std::mem::take(&mut content)),
            "integer" => integer(content.trim()),
            "true" => Node::Bool(true),
            "false" => Node::Bool(false),
            "array" | "dict" => match stack.pop()? {
                Open::Array(items) => Node::Array(items),
                Open::Dict(map, None) => Node::Dict(map),
                Open::Dict(_, Some(_)) => return None,
            },
            "date" | "real" | "data" => Node::Other,
            _ => return None,
        };
        match stack.last_mut() {
            Some(Open::Array(items)) => items.push(value),
            Some(Open::Dict(map, key)) => {
                map.insert(key.take()?, value);
            }
            None if root.is_none() => root = Some(value),
            None => return None,
        }
    }
    root.filter(|_| stack.is_empty())
}

// ------------------------------------------------------------------------------------------------------------- binaire

/// Format `bplist00` : des objets, une table de leurs positions, puis 32 octets qui disent où elle est.
struct Binary<'a> {
    bytes: &'a [u8],
    offset_size: usize,
    ref_size: usize,
    count: usize,
    top: usize,
    table: usize,
    budget: usize,
}

fn number(bytes: &[u8]) -> Option<usize> {
    (bytes.len() <= 8).then(|| bytes.iter().fold(0u64, |n, b| n << 8 | u64::from(*b))).and_then(|n| usize::try_from(n).ok())
}

impl<'a> Binary<'a> {
    fn open(bytes: &'a [u8]) -> Option<Self> {
        let trailer = bytes.get(bytes.len().checked_sub(32)?..)?;
        let (offset_size, ref_size) = (usize::from(trailer[6]), usize::from(trailer[7]));
        let sizes = 1..=8;
        (sizes.contains(&offset_size) && sizes.contains(&ref_size)).then_some(())?;
        Some(Self { bytes, offset_size, ref_size, count: number(&trailer[8..16])?, top: number(&trailer[16..24])?, table: number(&trailer[24..32])?, budget: MAX_NODES })
    }

    fn root(mut self) -> Option<Node> {
        self.object(self.top, 0)
    }

    fn slice(&self, start: usize, len: usize) -> Option<&'a [u8]> {
        self.bytes.get(start..start.checked_add(len)?)
    }

    fn object(&mut self, index: usize, depth: usize) -> Option<Node> {
        // Le budget compte chaque lecture : un objet cité mille fois est lu, donc compté, mille fois.
        self.budget = self.budget.checked_sub(1)?;
        if depth > MAX_DEPTH || index >= self.count {
            return None;
        }
        let at = number(self.slice(self.table.checked_add(index.checked_mul(self.offset_size)?)?, self.offset_size)?)?;
        let marker = *self.bytes.get(at)?;
        let (kind, low) = (marker >> 4, usize::from(marker & 0x0f));
        match kind {
            0x0 => Some(match low {
                8 => Node::Bool(false),
                9 => Node::Bool(true),
                _ => Node::Other,
            }),
            0x1 => {
                // 1, 2 et 4 octets : positif ; 8 octets : signé ; 16 octets : hors de portée ici.
                let raw = self.slice(at + 1, 1usize << low.min(4))?;
                Some(if raw.len() > 8 { Node::Other } else { Node::Int(raw.iter().fold(0u64, |n, b| n << 8 | u64::from(*b)) as i64) })
            }
            0x5 | 0x6 | 0xa | 0xd => self.sized(kind, low, at + 1, depth),
            _ => Some(Node::Other),
        }
    }

    /// Objets précédés de leur taille : dans le marqueur, ou dans l'entier qui le suit quand elle atteint 15.
    fn sized(&mut self, kind: u8, low: usize, start: usize, depth: usize) -> Option<Node> {
        let (len, start) = if low < 15 {
            (low, start)
        } else {
            let marker = *self.bytes.get(start)?;
            let size = 1usize << (marker & 0x0f).min(4);
            (marker >> 4 == 1).then_some(())?;
            (number(self.slice(start + 1, size)?)?, start + 1 + size)
        };
        match kind {
            0x5 => self.slice(start, len).map(|raw| Node::Text(String::from_utf8_lossy(raw).into_owned())),
            0x6 => {
                let units: Vec<u16> = self.slice(start, len.checked_mul(2)?)?.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                Some(Node::Text(String::from_utf16_lossy(&units)))
            }
            0xa => self.references(start, len)?.into_iter().map(|i| self.object(i, depth + 1)).collect::<Option<_>>().map(Node::Array),
            _ => {
                let keys = self.references(start, len)?;
                let values = self.references(start + len * self.ref_size, len)?;
                let mut map = BTreeMap::new();
                for (key, value) in keys.into_iter().zip(values) {
                    let Node::Text(key) = self.object(key, depth + 1)? else { return None };
                    map.insert(key, self.object(value, depth + 1)?);
                }
                Some(Node::Dict(map))
            }
        }
    }

    fn references(&self, start: usize, len: usize) -> Option<Vec<usize>> {
        self.slice(start, len.checked_mul(self.ref_size)?)?.chunks_exact(self.ref_size).map(number).collect()
    }
}
