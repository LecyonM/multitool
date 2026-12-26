//! Lecture d'un bloc TIFF/EXIF (photos) : appareil, dates, position GPS, auteur, miniature intégrée.
//! Tout est lu avec contrôle des bornes : un fichier abîmé ou piégé donne une erreur ou moins de champs, jamais un plantage.

use std::collections::HashSet;

use multitool_core::i18n::tr;

use super::model::{Item, Kind};

const GROUP: &str = "EXIF";
const MAX_ENTRIES: usize = 512;
const MAX_IFDS: usize = 16;
/// Au-delà, un champ n'est pas affiché en entier (un MakerNote peut peser des centaines de Ko).
const MAX_VALUE: usize = 4096;

#[derive(Debug, Default)]
pub struct Exif {
    pub items: Vec<Item>,
    pub orientation: Option<u16>,
    pub has_thumbnail: bool,
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    data: &'a [u8],
    little: bool,
}

impl<'a> Reader<'a> {
    fn bytes(&self, off: usize, len: usize) -> Option<&'a [u8]> {
        self.data.get(off..off.checked_add(len)?)
    }

    fn u16(&self, off: usize) -> Option<u16> {
        let b = self.bytes(off, 2)?;
        Some(if self.little { u16::from_le_bytes([b[0], b[1]]) } else { u16::from_be_bytes([b[0], b[1]]) })
    }

    fn u32(&self, off: usize) -> Option<u32> {
        let b = self.bytes(off, 4)?;
        let a = [b[0], b[1], b[2], b[3]];
        Some(if self.little { u32::from_le_bytes(a) } else { u32::from_be_bytes(a) })
    }

    fn rational(&self, off: usize) -> Option<(u32, u32)> {
        Some((self.u32(off)?, self.u32(off + 4)?))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ifd {
    Main,
    Exif,
    Gps,
}

struct Entry {
    tag: u16,
    kind: u16,
    count: usize,
    /// Position des données dans le bloc (dans l'entrée elle-même si elles tiennent sur 4 octets).
    at: usize,
}

fn type_size(kind: u16) -> usize {
    match kind {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 => 4,
        5 | 10 | 12 => 8,
        _ => 0,
    }
}

fn read_entry(r: &Reader, base: usize) -> Option<Entry> {
    let tag = r.u16(base)?;
    let kind = r.u16(base + 2)?;
    let count = r.u32(base + 4)? as usize;
    let size = type_size(kind).checked_mul(count)?;
    let at = if size <= 4 { base + 8 } else { r.u32(base + 8)? as usize };
    r.bytes(at, size)?;
    Some(Entry { tag, kind, count, at })
}

/// Lit un bloc TIFF complet (après l'en-tête « Exif\0\0 » d'un JPEG).
pub fn parse(tiff: &[u8]) -> Result<Exif, String> {
    let little = match tiff.get(0..2) {
        Some(b"II") => true,
        Some(b"MM") => false,
        _ => return Err(tr("En-tête EXIF illisible.", "Unreadable EXIF header.").into()),
    };
    let r = Reader { data: tiff, little };
    if r.u16(2) != Some(42) {
        return Err(tr("En-tête EXIF illisible.", "Unreadable EXIF header.").into());
    }
    let first = r.u32(4).ok_or_else(|| tr("En-tête EXIF tronqué.", "Truncated EXIF header.").to_string())? as usize;
    let mut out = Exif::default();
    let mut seen = HashSet::new();
    let mut gps = Gps::default();
    let mut next = Some(first);
    let mut index = 0;
    while let Some(off) = next {
        if index >= 2 {
            break;
        }
        next = read_ifd(&r, off, Ifd::Main, index == 1, &mut out, &mut gps, &mut seen);
        index += 1;
    }
    gps.finish(&mut out.items);
    Ok(out)
}

/// Lit un répertoire ; renvoie l'adresse du suivant (la miniature suit le principal).
fn read_ifd(r: &Reader, off: usize, ifd: Ifd, thumbnail: bool, out: &mut Exif, gps: &mut Gps, seen: &mut HashSet<usize>) -> Option<usize> {
    if seen.len() >= MAX_IFDS || !seen.insert(off) {
        return None;
    }
    let count = (r.u16(off)? as usize).min(MAX_ENTRIES);
    for i in 0..count {
        let Some(entry) = read_entry(r, off + 2 + i * 12) else { continue };
        if thumbnail {
            if entry.tag == 0x0201 || entry.tag == 0x0111 {
                out.has_thumbnail = true;
            }
            continue;
        }
        match (ifd, entry.tag) {
            (Ifd::Main, 0x8769) => {
                if let Some(sub) = r.u32(entry.at) {
                    read_ifd(r, sub as usize, Ifd::Exif, false, out, gps, seen);
                }
            }
            (Ifd::Main, 0x8825) => {
                if let Some(sub) = r.u32(entry.at) {
                    read_ifd(r, sub as usize, Ifd::Gps, false, out, gps, seen);
                }
            }
            (Ifd::Gps, _) => gps.take(r, &entry),
            _ => describe(r, ifd, &entry, out),
        }
    }
    let next = r.u32(off + 2 + count * 12)? as usize;
    (next != 0).then_some(next)
}

fn describe(r: &Reader, ifd: Ifd, entry: &Entry, out: &mut Exif) {
    if ifd == Ifd::Main && entry.tag == 0x0112 {
        out.orientation = r.u16(entry.at);
    }
    let Some((name, kind)) = tag_info(ifd, entry.tag) else { return };
    let value = if entry.tag == 0x927C {
        format!("{} {}", entry.count, tr("octets", "bytes"))
    } else {
        match format_value(r, entry, entry.tag) {
            Some(v) if !v.trim().is_empty() => v,
            _ => return,
        }
    };
    out.items.push(Item::new(GROUP, name, value, kind));
}

pub fn orientation_text(value: u16) -> String {
    match value {
        1 => tr("normale", "normal").into(),
        2 => tr("miroir horizontal", "mirrored horizontally").into(),
        3 => tr("tournée de 180°", "rotated 180°").into(),
        4 => tr("miroir vertical", "mirrored vertically").into(),
        5 | 7 => tr("couchée et en miroir", "transposed").into(),
        6 => tr("tournée de 90° (sens horaire)", "rotated 90° clockwise").into(),
        8 => tr("tournée de 90° (sens antihoraire)", "rotated 90° counter-clockwise").into(),
        n => n.to_string(),
    }
}

fn tag_info(ifd: Ifd, tag: u16) -> Option<(&'static str, Kind)> {
    Some(match (ifd, tag) {
        (Ifd::Main, 0x010E) => (tr("Description de l'image", "Image description"), Kind::Person),
        (Ifd::Main, 0x010F) => (tr("Marque de l'appareil", "Camera make"), Kind::Device),
        (Ifd::Main, 0x0110) => (tr("Modèle de l'appareil", "Camera model"), Kind::Device),
        (Ifd::Main, 0x0131) => (tr("Logiciel", "Software"), Kind::Software),
        (Ifd::Main, 0x0132) => (tr("Date de modification", "Modification date"), Kind::Date),
        (Ifd::Main, 0x013B) => (tr("Auteur", "Artist"), Kind::Person),
        (Ifd::Main, 0x8298) => (tr("Droits d'auteur", "Copyright"), Kind::Person),
        (Ifd::Main, 0x9C9B) => (tr("Titre (Windows)", "Title (Windows)"), Kind::Person),
        (Ifd::Main, 0x9C9C) => (tr("Commentaire (Windows)", "Comment (Windows)"), Kind::Person),
        (Ifd::Main, 0x9C9D) => (tr("Auteur (Windows)", "Author (Windows)"), Kind::Person),
        (Ifd::Main, 0x9C9E) => (tr("Mots-clés (Windows)", "Keywords (Windows)"), Kind::Person),
        (Ifd::Main, 0x9C9F) => (tr("Sujet (Windows)", "Subject (Windows)"), Kind::Person),
        (Ifd::Exif, 0x829A) => (tr("Temps d'exposition", "Exposure time"), Kind::Technical),
        (Ifd::Exif, 0x829D) => (tr("Ouverture (f/)", "Aperture (f/)"), Kind::Technical),
        (Ifd::Exif, 0x8827) => (tr("Sensibilité ISO", "ISO speed"), Kind::Technical),
        (Ifd::Exif, 0x9003) => (tr("Date de prise de vue", "Date taken"), Kind::Date),
        (Ifd::Exif, 0x9004) => (tr("Date de numérisation", "Date digitized"), Kind::Date),
        (Ifd::Exif, 0x9010) => (tr("Décalage horaire (modification)", "Time zone offset (modified)"), Kind::Date),
        (Ifd::Exif, 0x9011) => (tr("Décalage horaire (prise de vue)", "Time zone offset (taken)"), Kind::Date),
        (Ifd::Exif, 0x9286) => (tr("Commentaire de l'utilisateur", "User comment"), Kind::Person),
        (Ifd::Exif, 0x920A) => (tr("Focale (mm)", "Focal length (mm)"), Kind::Technical),
        (Ifd::Exif, 0x927C) => (tr("Données du fabricant (MakerNote)", "Manufacturer data (MakerNote)"), Kind::Hidden),
        (Ifd::Exif, 0xA420) => (tr("Identifiant unique de l'image", "Unique image ID"), Kind::Identifier),
        (Ifd::Exif, 0xA430) => (tr("Propriétaire de l'appareil", "Camera owner"), Kind::Person),
        (Ifd::Exif, 0xA431) => (tr("Numéro de série de l'appareil", "Camera serial number"), Kind::Device),
        (Ifd::Exif, 0xA433) => (tr("Marque de l'objectif", "Lens make"), Kind::Device),
        (Ifd::Exif, 0xA434) => (tr("Modèle de l'objectif", "Lens model"), Kind::Device),
        (Ifd::Exif, 0xA435) => (tr("Numéro de série de l'objectif", "Lens serial number"), Kind::Device),
        _ => return None,
    })
}

fn ascii(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let slice = &bytes[..end];
    match std::str::from_utf8(slice) {
        Ok(s) => s.trim().to_string(),
        // Beaucoup d'appareils écrivent du Latin-1 : chaque octet est un caractère.
        Err(_) => slice.iter().map(|&b| b as char).collect::<String>().trim().to_string(),
    }
}

fn utf16(bytes: &[u8], little: bool) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| if little { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) }).collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end]).trim().to_string()
}

fn user_comment(bytes: &[u8], little: bool) -> String {
    let (head, body) = bytes.split_at(bytes.len().min(8));
    if head.starts_with(b"UNICODE") {
        return utf16(body, little);
    }
    ascii(body)
}

fn format_value(r: &Reader, entry: &Entry, tag: u16) -> Option<String> {
    let size = type_size(entry.kind) * entry.count;
    let data = r.bytes(entry.at, size.min(MAX_VALUE))?;
    if matches!(tag, 0x9C9B..=0x9C9F) {
        return Some(utf16(data, true));
    }
    if tag == 0x9286 {
        return Some(user_comment(data, r.little));
    }
    match entry.kind {
        2 => Some(ascii(data)),
        1 | 7 => Some(data.iter().take(16).map(|b| b.to_string()).collect::<Vec<_>>().join(" ")),
        3 => Some(numbers((0..entry.count.min(8)).filter_map(|i| r.u16(entry.at + i * 2)).map(|n| n.to_string()))),
        4 => Some(numbers((0..entry.count.min(8)).filter_map(|i| r.u32(entry.at + i * 4)).map(|n| n.to_string()))),
        5 => Some(numbers((0..entry.count.min(4)).filter_map(|i| r.rational(entry.at + i * 8)).map(|(n, d)| rational_text(n, d, tag)))),
        10 => Some(numbers((0..entry.count.min(4)).filter_map(|i| r.rational(entry.at + i * 8)).map(|(n, d)| rational_text(n, d, tag)))),
        _ => None,
    }
}

fn numbers(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(", ")
}

fn rational_text(n: u32, d: u32, tag: u16) -> String {
    if d == 0 {
        return "–".into();
    }
    if tag == 0x829A && n == 1 {
        return format!("1/{d} s");
    }
    if tag == 0x829A {
        let seconds = n as f64 / d as f64;
        return if seconds < 1.0 { format!("1/{} s", (1.0 / seconds).round() as u64) } else { format!("{seconds} s") };
    }
    let value = n as f64 / d as f64;
    let text = format!("{value:.2}");
    text.trim_end_matches('0').trim_end_matches('.').to_string()
}

// ---------------------------------------------------------------------------------------------------------------------------
// GPS

#[derive(Default)]
struct Gps {
    lat_ref: Option<u8>,
    lat: Option<f64>,
    lon_ref: Option<u8>,
    lon: Option<f64>,
    alt_below: bool,
    alt: Option<f64>,
    date: Option<String>,
    time: Option<String>,
    direction: Option<f64>,
}

impl Gps {
    fn take(&mut self, r: &Reader, e: &Entry) {
        match e.tag {
            0x0001 => self.lat_ref = r.bytes(e.at, 1).map(|b| b[0]),
            0x0002 => self.lat = degrees(r, e),
            0x0003 => self.lon_ref = r.bytes(e.at, 1).map(|b| b[0]),
            0x0004 => self.lon = degrees(r, e),
            0x0005 => self.alt_below = r.bytes(e.at, 1).is_some_and(|b| b[0] == 1),
            0x0006 => self.alt = r.rational(e.at).filter(|r| r.1 != 0).map(|(n, d)| n as f64 / d as f64),
            0x0007 if e.count == 3 => {
                let part = |i: usize| r.rational(e.at + i * 8).filter(|r| r.1 != 0).map(|(n, d)| (n as f64 / d as f64).round() as u32);
                if let (Some(h), Some(m), Some(s)) = (part(0), part(1), part(2)) {
                    self.time = Some(format!("{h:02}:{m:02}:{s:02} UTC"));
                }
            }
            0x0011 => self.direction = r.rational(e.at).filter(|r| r.1 != 0).map(|(n, d)| n as f64 / d as f64),
            0x001D => self.date = r.bytes(e.at, e.count.min(32)).map(ascii),
            _ => {}
        }
    }

    fn finish(self, items: &mut Vec<Item>) {
        if let (Some(lat), Some(lon)) = (self.lat, self.lon) {
            let ns = if self.lat_ref == Some(b'S') { 'S' } else { 'N' };
            let ew = if self.lon_ref == Some(b'W') { 'W' } else { 'E' };
            let text = format!("{lat:.5}° {ns}, {lon:.5}° {ew}");
            items.push(Item::new("GPS", tr("Position GPS", "GPS position"), text, Kind::Location));
        }
        if let Some(alt) = self.alt {
            let sign = if self.alt_below { "-" } else { "" };
            items.push(Item::new("GPS", tr("Altitude", "Altitude"), format!("{sign}{alt:.0} m"), Kind::Location));
        }
        if let Some(direction) = self.direction {
            items.push(Item::new("GPS", tr("Direction de la prise de vue", "Direction of the shot"), format!("{direction:.0}°"), Kind::Location));
        }
        let stamp = [self.date, self.time].into_iter().flatten().collect::<Vec<_>>().join(" ");
        if !stamp.is_empty() {
            items.push(Item::new("GPS", tr("Date et heure GPS", "GPS date and time"), stamp, Kind::Date));
        }
    }
}

/// Trois rationnels (degrés, minutes, secondes) en degrés décimaux, signe laissé à la référence N/S/E/W.
fn degrees(r: &Reader, e: &Entry) -> Option<f64> {
    if e.count != 3 || e.kind != 5 {
        return None;
    }
    let part = |i: usize| r.rational(e.at + i * 8).filter(|r| r.1 != 0).map(|(n, d)| n as f64 / d as f64);
    Some(part(0)? + part(1)? / 60.0 + part(2)? / 3600.0)
}

/// Bloc EXIF minimal (ordre d'octets « grand boutiste ») qui ne contient que l'orientation :
/// c'est ce que l'on garde pour qu'une photo prise en portrait ne s'affiche pas couchée.
pub fn orientation_only(orientation: u16) -> Vec<u8> {
    let mut block = Vec::with_capacity(26);
    block.extend_from_slice(b"MM\0\x2A\0\0\0\x08");
    block.extend_from_slice(&1u16.to_be_bytes());
    block.extend_from_slice(&0x0112u16.to_be_bytes());
    block.extend_from_slice(&3u16.to_be_bytes());
    block.extend_from_slice(&1u32.to_be_bytes());
    block.extend_from_slice(&orientation.to_be_bytes());
    block.extend_from_slice(&[0, 0]);
    block.extend_from_slice(&0u32.to_be_bytes());
    block
}
