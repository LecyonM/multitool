//! WebP : lecture des blocs EXIF et XMP, copie sans eux (les drapeaux de l'en-tête VP8X sont mis à jour).

use multitool_core::format_size;
use multitool_core::i18n::tr;
use multitool_core::tf;

use super::model::{Format, Kind, Report};
use super::{tiff, xmp};

struct Chunk {
    kind: [u8; 4],
    /// Données du bloc, sans l'octet de remplissage.
    body: (usize, usize),
}

struct Parsed {
    chunks: Vec<Chunk>,
    /// Fin du conteneur RIFF annoncée par son en-tête.
    end: usize,
}

fn parse(data: &[u8]) -> Result<Parsed, String> {
    if data.len() < 12 || &data[0..4] != b"RIFF" || &data[8..12] != b"WEBP" {
        return Err(tr("Ce n'est pas un WebP valide.", "This is not a valid WebP.").into());
    }
    let truncated = || tr("Le WebP est tronqué ou abîmé.", "The WebP is truncated or damaged.").to_string();
    let declared = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let end = declared.checked_add(8).ok_or_else(truncated)?;
    if end > data.len() || end < 12 {
        return Err(truncated());
    }
    let mut chunks = Vec::new();
    let mut pos = 12;
    while pos + 8 <= end {
        let kind = [data[pos], data[pos + 1], data[pos + 2], data[pos + 3]];
        let size = u32::from_le_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]) as usize;
        let body_end = pos.checked_add(8).and_then(|n| n.checked_add(size)).ok_or_else(truncated)?;
        if body_end > end {
            return Err(truncated());
        }
        chunks.push(Chunk { kind, body: (pos + 8, body_end) });
        pos = body_end + (size & 1);
    }
    Ok(Parsed { chunks, end })
}

/// Le bloc EXIF d'un WebP commence parfois par « Exif\0\0 ».
fn tiff_of(body: &[u8]) -> &[u8] {
    body.strip_prefix(b"Exif\0\0").unwrap_or(body)
}

pub fn read(data: &[u8]) -> Result<Report, String> {
    let parsed = parse(data)?;
    let mut report = Report::new(Format::Webp);
    for chunk in &parsed.chunks {
        let body = &data[chunk.body.0..chunk.body.1];
        match &chunk.kind {
            b"EXIF" => match tiff::parse(tiff_of(body)) {
                Ok(exif) => {
                    if let Some(o) = exif.orientation.filter(|&o| o != 1) {
                        report.kept.push(tf!("Orientation de l'image : {}", "Image orientation: {}", tiff::orientation_text(o)));
                    }
                    report.items.extend(exif.items);
                }
                Err(e) => report.add("EXIF", tr("Bloc EXIF illisible", "Unreadable EXIF block"), e, Kind::Hidden),
            },
            b"XMP " => report.items.extend(xmp::read(body)),
            b"ICCP" => report.kept.push(tr("Profil de couleur (ICC)", "Colour profile (ICC)").into()),
            _ => {}
        }
    }
    let trailing = data.len() - parsed.end;
    if trailing > 0 {
        report.add("WebP", tr("Données après la fin de l'image", "Data after the end of the image"), format_size(trailing as u64), Kind::Hidden);
    }
    Ok(report)
}

fn push(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(kind);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(0);
    }
}

pub fn clean(data: &[u8], keep_orientation: bool) -> Result<Vec<u8>, String> {
    let parsed = parse(data)?;
    let orientation = parsed.chunks.iter().find(|c| &c.kind == b"EXIF").and_then(|c| tiff::parse(tiff_of(&data[c.body.0..c.body.1])).ok()).and_then(|e| e.orientation);
    let orientation = orientation.filter(|o| keep_orientation && (2..=8).contains(o));
    let mut body = Vec::with_capacity(data.len());
    body.extend_from_slice(b"WEBP");
    for chunk in &parsed.chunks {
        let payload = &data[chunk.body.0..chunk.body.1];
        match &chunk.kind {
            b"EXIF" | b"XMP " => {}
            b"VP8X" if !payload.is_empty() => {
                let mut head = payload.to_vec();
                head[0] &= !0x0C;
                if orientation.is_some() {
                    head[0] |= 0x08;
                }
                push(&mut body, b"VP8X", &head);
            }
            kind => push(&mut body, kind, payload),
        }
    }
    if let Some(value) = orientation {
        push(&mut body, b"EXIF", &tiff::orientation_only(value));
    }
    let mut out = Vec::with_capacity(body.len() + 8);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}
