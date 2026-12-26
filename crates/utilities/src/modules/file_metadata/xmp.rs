//! XMP (paquet XML joint aux photos et aux PDF) et IPTC (légende, auteur, lieu, mots-clés saisis dans un logiciel de photo).

use multitool_core::i18n::tr;

use super::model::{Item, Kind};
use super::xmlflat::{flatten, Leaf};

const GROUP: &str = "XMP";
/// Taille maximale d'un paquet XMP lu (un paquet normal pèse quelques Ko).
pub const MAX_PACKET: usize = 4 * 1024 * 1024;
const MAX_ITEMS: usize = 60;
const MAX_VALUE_CHARS: usize = 300;

/// Nature d'une propriété XMP d'après son nom qualifié.
fn classify(name: &str) -> Option<(String, Kind)> {
    let lower = name.to_ascii_lowercase();
    let (prefix, local) = lower.split_once(':').unwrap_or(("", &lower));
    // Réglages de développement, historique technique, structures sans intérêt pour la vie privée.
    if matches!(prefix, "crs" | "rdf" | "x" | "xmpmeta" | "stref" | "stevt" | "xmpg" | "xmptpg" | "pdfx" | "pdfaid" | "xmprights") {
        return None;
    }
    let kind = match (prefix, local) {
        ("dc", "creator" | "contributor" | "publisher" | "rights" | "title" | "description" | "subject" | "source") => Kind::Person,
        ("xmp", "creatortool") | ("pdf", "producer") | ("photoshop", "source") => Kind::Software,
        ("xmp", "createdate" | "modifydate" | "metadatadate") | ("photoshop", "datecreated") | ("xmpmm", "versionid") => Kind::Date,
        ("xmpmm", "documentid" | "instanceid" | "originaldocumentid" | "derivedfrom") => Kind::Identifier,
        ("tiff", "make" | "model") | ("aux", "serialnumber" | "lens" | "lensserialnumber" | "lensinfo" | "lensid" | "firmware") => Kind::Device,
        ("tiff", "artist" | "copyright") => Kind::Person,
        ("photoshop", "city" | "state" | "country" | "location") | ("iptc4xmpcore", "location" | "countrycode") | ("iptc4xmpext", _) => Kind::Location,
        ("exif", l) if l.starts_with("gps") => Kind::Location,
        ("exif", "datetimeoriginal" | "datetimedigitized") => Kind::Date,
        ("photoshop", "credit" | "authorsposition" | "captionwriter" | "headline" | "instructions" | "transmissionreference") => Kind::Person,
        ("photoshop" | "iptc4xmpcore" | "plus" | "pdf", _) => Kind::Person,
        ("exif" | "tiff", _) => Kind::Technical,
        _ => return None,
    };
    Some((name.to_string(), kind))
}

fn clip(text: &str) -> String {
    let single: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= MAX_VALUE_CHARS {
        single
    } else {
        format!("{}…", single.chars().take(MAX_VALUE_CHARS).collect::<String>())
    }
}

/// Joint les valeurs d'une liste XMP (`<rdf:li>` répétés) sous le nom de la propriété qui les contient.
fn properties(leaves: Vec<Leaf>) -> Vec<(String, String)> {
    let mut merged: Vec<(String, String)> = Vec::new();
    for leaf in leaves {
        let name = if leaf.name == "rdf:li" {
            // Propriété = le plus proche parent qui n'est pas une structure RDF (Bag, Seq, Alt).
            match leaf.parents.iter().rev().find(|p| !matches!(p.as_str(), "rdf:Bag" | "rdf:Seq" | "rdf:Alt" | "rdf:li")) {
                Some(parent) => parent.clone(),
                None => continue,
            }
        } else {
            leaf.name
        };
        match merged.iter_mut().find(|(n, _)| *n == name) {
            Some((_, value)) => {
                value.push_str(", ");
                value.push_str(&leaf.value);
            }
            None => merged.push((name, leaf.value)),
        }
    }
    merged
}

/// Lit un paquet XMP : renvoie les propriétés personnelles ou techniques repérées.
pub fn read(packet: &[u8]) -> Vec<Item> {
    let text = String::from_utf8_lossy(packet);
    // Le paquet est entouré d'instructions `<?xpacket …?>` et de blancs de remplissage : le lecteur XML les ignore.
    let (leaves, _) = flatten(&text);
    let mut items: Vec<Item> = Vec::new();
    for (name, value) in properties(leaves) {
        if items.len() >= MAX_ITEMS {
            break;
        }
        let Some((name, kind)) = classify(&name) else { continue };
        if value.trim().is_empty() {
            continue;
        }
        items.push(Item::new(GROUP, name, clip(&value), kind));
    }
    items
}

// ---------------------------------------------------------------------------------------------------------------------------
// IPTC (ressource « Photoshop » 0x0404 du segment APP13 d'un JPEG)

fn iptc_name(record: u8, dataset: u8) -> Option<(&'static str, Kind)> {
    Some(match (record, dataset) {
        (2, 5) => (tr("Titre", "Title"), Kind::Person),
        (2, 25) => (tr("Mots-clés", "Keywords"), Kind::Person),
        (2, 55) => (tr("Date de création", "Creation date"), Kind::Date),
        (2, 80) => (tr("Auteur", "By-line"), Kind::Person),
        (2, 85) => (tr("Fonction de l'auteur", "By-line title"), Kind::Person),
        (2, 90) => (tr("Ville", "City"), Kind::Location),
        (2, 92) => (tr("Lieu précis", "Sub-location"), Kind::Location),
        (2, 95) => (tr("Région", "State or province"), Kind::Location),
        (2, 101) => (tr("Pays", "Country"), Kind::Location),
        (2, 110) => (tr("Crédit", "Credit"), Kind::Person),
        (2, 115) => (tr("Source", "Source"), Kind::Person),
        (2, 116) => (tr("Droits d'auteur", "Copyright"), Kind::Person),
        (2, 120) => (tr("Légende", "Caption"), Kind::Person),
        (2, 122) => (tr("Rédacteur de la légende", "Caption writer"), Kind::Person),
        _ => return None,
    })
}

/// Lit les ressources « Photoshop » d'un APP13 (`Photoshop 3.0\0` déjà retiré) et y cherche l'IPTC (0x0404).
pub fn read_iptc(data: &[u8]) -> Vec<Item> {
    let mut items = Vec::new();
    let mut pos = 0;
    while pos + 12 <= data.len() && &data[pos..pos + 4] == b"8BIM" {
        let id = u16::from_be_bytes([data[pos + 4], data[pos + 5]]);
        let name_len = data[pos + 6] as usize;
        let name_block = (1 + name_len + 1) & !1;
        let size_at = pos + 6 + name_block;
        let Some(size_bytes) = data.get(size_at..size_at + 4) else { break };
        let size = u32::from_be_bytes([size_bytes[0], size_bytes[1], size_bytes[2], size_bytes[3]]) as usize;
        let start = size_at + 4;
        let Some(body) = data.get(start..start.saturating_add(size).min(data.len())) else { break };
        if id == 0x0404 {
            items.extend(read_datasets(body));
        }
        pos = start + ((size + 1) & !1);
    }
    items
}

fn read_datasets(body: &[u8]) -> Vec<Item> {
    let mut items: Vec<Item> = Vec::new();
    let mut pos = 0;
    while pos + 5 <= body.len() && body[pos] == 0x1C {
        let (record, dataset) = (body[pos + 1], body[pos + 2]);
        let size = u16::from_be_bytes([body[pos + 3], body[pos + 4]]) as usize;
        if size >= 0x8000 {
            break;
        }
        let Some(bytes) = body.get(pos + 5..pos + 5 + size) else { break };
        pos += 5 + size;
        let Some((name, kind)) = iptc_name(record, dataset) else { continue };
        let value = clip(&String::from_utf8_lossy(bytes));
        if value.is_empty() {
            continue;
        }
        match items.iter_mut().find(|i| i.name == name) {
            Some(existing) => {
                existing.value.push_str(", ");
                existing.value.push_str(&value);
            }
            None => items.push(Item::new("IPTC", name, value, kind)),
        }
    }
    items
}
