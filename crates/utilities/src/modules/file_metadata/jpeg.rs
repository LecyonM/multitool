//! JPEG : lecture des segments d'information (EXIF, XMP, IPTC, commentaires, miniatures, données après la fin de l'image)
//! et copie sans ces segments. Les données de l'image (les octets compressés) ne sont jamais recodées.

use multitool_core::format_size;
use multitool_core::i18n::tr;
use multitool_core::tf;

use super::model::{Format, Kind, Report};
use super::{tiff, xmp};

const EXIF: &[u8] = b"Exif\0\0";
const XMP: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
const XMP_EXTENDED: &[u8] = b"http://ns.adobe.com/xmp/extension/\0";
const PHOTOSHOP: &[u8] = b"Photoshop 3.0\0";
const ICC: &[u8] = b"ICC_PROFILE\0";

struct Segment {
    marker: u8,
    /// Position du premier 0xFF du marqueur.
    start: usize,
    /// Fin du segment (pour SOS, fin des données compressées incluses).
    end: usize,
    /// Début des données du segment (après les deux octets de longueur) et fin de ces données.
    body: (usize, usize),
}

impl Segment {
    fn payload<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        &data[self.body.0..self.body.1]
    }
}

struct Parsed {
    segments: Vec<Segment>,
    /// Fin de l'image (juste après le marqueur EOI).
    image_end: usize,
}

fn parse(data: &[u8]) -> Result<Parsed, String> {
    if data.get(0..2) != Some(&[0xFF, 0xD8]) {
        return Err(tr("Ce n'est pas un JPEG valide.", "This is not a valid JPEG.").into());
    }
    let truncated = || tr("Le JPEG est tronqué ou abîmé.", "The JPEG is truncated or damaged.").to_string();
    let mut segments = Vec::new();
    let mut pos = 2;
    loop {
        while data.get(pos) == Some(&0xFF) && data.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        if data.get(pos) != Some(&0xFF) {
            return Err(truncated());
        }
        let marker = *data.get(pos + 1).ok_or_else(truncated)?;
        match marker {
            0xD9 => return Ok(Parsed { segments, image_end: pos + 2 }),
            0x00 | 0x01 | 0xD0..=0xD7 => {
                pos += 2;
                continue;
            }
            _ => {}
        }
        let length = u16::from_be_bytes([*data.get(pos + 2).ok_or_else(truncated)?, *data.get(pos + 3).ok_or_else(truncated)?]) as usize;
        if length < 2 || pos + 2 + length > data.len() {
            return Err(truncated());
        }
        let body = (pos + 4, pos + 2 + length);
        let mut end = pos + 2 + length;
        if marker == 0xDA {
            end = entropy_end(data, end).ok_or_else(truncated)?;
        }
        segments.push(Segment { marker, start: pos, end, body });
        pos = end;
    }
}

/// Fin des données compressées d'un balayage : le prochain marqueur qui n'est ni un octet bourré (FF00) ni un redémarrage (FFD0-D7).
fn entropy_end(data: &[u8], from: usize) -> Option<usize> {
    let mut j = from;
    loop {
        let at = j + data.get(j..)?.iter().position(|&b| b == 0xFF)?;
        match *data.get(at + 1)? {
            0x00 | 0xD0..=0xD7 => j = at + 2,
            0xFF => j = at + 1,
            _ => return Some(at),
        }
    }
}

/// Description d'un segment qui sera retiré mais que l'on ne sait pas lire.
fn unknown_label(marker: u8, payload: &[u8]) -> String {
    let id: String = payload.iter().take(16).take_while(|&&b| b != 0).filter(|b| b.is_ascii_graphic() || **b == b' ').map(|&b| b as char).collect();
    let n = marker - 0xE0;
    if id.is_empty() {
        format!("APP{n}")
    } else {
        format!("APP{n} ({id})")
    }
}

pub fn read(data: &[u8]) -> Result<Report, String> {
    let parsed = parse(data)?;
    let mut report = Report::new(Format::Jpeg);
    let mut orientation = None;
    let mut thumbnail = false;
    for seg in &parsed.segments {
        let payload = seg.payload(data);
        match seg.marker {
            0xE0 if payload.starts_with(b"JFIF\0") => {
                if payload.get(12).copied().unwrap_or(0) != 0 && payload.get(13).copied().unwrap_or(0) != 0 {
                    thumbnail = true;
                }
            }
            0xE0 if payload.starts_with(b"JFXX\0") => thumbnail = true,
            0xE1 if payload.starts_with(EXIF) => {
                match tiff::parse(&payload[EXIF.len()..]) {
                    Ok(exif) => {
                        orientation = orientation.or(exif.orientation);
                        thumbnail |= exif.has_thumbnail;
                        report.items.extend(exif.items);
                    }
                    Err(e) => report.add("EXIF", tr("Bloc EXIF illisible", "Unreadable EXIF block"), e, Kind::Hidden),
                }
            }
            0xE1 if payload.starts_with(XMP) => report.items.extend(xmp::read(&payload[XMP.len()..])),
            0xE1 if payload.starts_with(XMP_EXTENDED) => {
                report.add("XMP", tr("XMP étendu", "Extended XMP"), format_size(payload.len() as u64), Kind::Hidden);
            }
            0xED if payload.starts_with(PHOTOSHOP) => report.items.extend(xmp::read_iptc(&payload[PHOTOSHOP.len()..])),
            0xFE => {
                let text = String::from_utf8_lossy(payload).trim().to_string();
                if !text.is_empty() {
                    report.add("JPEG", tr("Commentaire", "Comment"), text.chars().take(300).collect::<String>(), Kind::Person);
                }
            }
            0xE2 if payload.starts_with(ICC) => report.kept.push(tr("Profil de couleur (ICC)", "Colour profile (ICC)").into()),
            0xEE if payload.starts_with(b"Adobe") => report.kept.push(tr("Marqueur de couleurs Adobe", "Adobe colour marker").into()),
            0xE0..=0xEF if !payload.starts_with(b"JFIF\0") && !payload.starts_with(EXIF) && !payload.starts_with(XMP) && !payload.starts_with(PHOTOSHOP) => {
                report.add("JPEG", tr("Segment supplémentaire", "Extra segment"), tf!("{} : {}", "{}: {}", unknown_label(seg.marker, payload), format_size(payload.len() as u64)), Kind::Hidden);
            }
            _ => {}
        }
    }
    if thumbnail {
        report.add("EXIF", tr("Miniature intégrée", "Embedded thumbnail"), tr("peut montrer l'image avant recadrage ou retouche", "can show the image before it was cropped or edited"), Kind::Hidden);
    }
    let trailing = data.len() - parsed.image_end;
    if trailing > 0 {
        report.add(
            "JPEG",
            tr("Données après la fin de l'image", "Data after the end of the image"),
            tf!("{} (souvent un reste de l'image avant recadrage)", "{} (often a leftover of the image before cropping)", format_size(trailing as u64)),
            Kind::Hidden,
        );
    }
    if let Some(value) = orientation.filter(|&o| o != 1) {
        report.kept.push(tf!("Orientation de la photo : {}", "Photo orientation: {}", tiff::orientation_text(value)));
    }
    Ok(report)
}

/// Copie du JPEG sans EXIF, XMP, IPTC, commentaires, miniatures ni données après l'image.
/// Reste : les tables et les données de l'image, le profil de couleur ICC, le marqueur Adobe et, si demandé, l'orientation.
pub fn clean(data: &[u8], keep_orientation: bool) -> Result<Vec<u8>, String> {
    let parsed = parse(data)?;
    let mut orientation = None;
    for seg in &parsed.segments {
        let payload = seg.payload(data);
        if seg.marker == 0xE1 && payload.starts_with(EXIF) {
            if let Ok(exif) = tiff::parse(&payload[EXIF.len()..]) {
                orientation = orientation.or(exif.orientation);
            }
        }
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    if let Some(value) = orientation.filter(|&o| keep_orientation && (2..=8).contains(&o)) {
        let block = tiff::orientation_only(value);
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((2 + EXIF.len() + block.len()) as u16).to_be_bytes());
        out.extend_from_slice(EXIF);
        out.extend_from_slice(&block);
    }
    for seg in &parsed.segments {
        let payload = seg.payload(data);
        match seg.marker {
            0xE0 if payload.starts_with(b"JFIF\0") && payload.len() >= 14 => {
                // Entête JFIF sans miniature (les deux dimensions à zéro).
                let mut head = payload[..14].to_vec();
                head[12] = 0;
                head[13] = 0;
                out.extend_from_slice(&[0xFF, 0xE0]);
                out.extend_from_slice(&((2 + head.len()) as u16).to_be_bytes());
                out.extend_from_slice(&head);
            }
            0xE2 if payload.starts_with(ICC) => out.extend_from_slice(&data[seg.start..seg.end]),
            0xEE if payload.starts_with(b"Adobe") => out.extend_from_slice(&data[seg.start..seg.end]),
            0xE0..=0xEF | 0xFE => {}
            _ => out.extend_from_slice(&data[seg.start..seg.end]),
        }
    }
    out.extend_from_slice(&[0xFF, 0xD9]);
    Ok(out)
}
