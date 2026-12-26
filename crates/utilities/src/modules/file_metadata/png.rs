//! PNG : lecture des blocs d'information (texte, EXIF, date, XMP, identifiants de provenance) et copie sans eux.

use std::io::Read;

use flate2::read::ZlibDecoder;
use multitool_core::format_size;
use multitool_core::i18n::tr;
use multitool_core::tf;

use super::model::{Format, Kind, Report};
use super::{tiff, xmp};

const SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
/// Un texte décompressé est lu jusqu'à cette taille (protection contre une « bombe »).
const MAX_TEXT: u64 = 256 * 1024;
const MAX_VALUE_CHARS: usize = 300;

struct Chunk {
    kind: [u8; 4],
    /// Du premier octet de la longueur à la fin du CRC.
    start: usize,
    end: usize,
    body: (usize, usize),
}

impl Chunk {
    fn body<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        &data[self.body.0..self.body.1]
    }
}

struct Parsed {
    chunks: Vec<Chunk>,
    /// Fin du fichier PNG (après IEND).
    end: usize,
}

fn parse(data: &[u8]) -> Result<Parsed, String> {
    if !data.starts_with(SIGNATURE) {
        return Err(tr("Ce n'est pas un PNG valide.", "This is not a valid PNG.").into());
    }
    let truncated = || tr("Le PNG est tronqué ou abîmé.", "The PNG is truncated or damaged.").to_string();
    let mut chunks = Vec::new();
    let mut pos = SIGNATURE.len();
    loop {
        let head = data.get(pos..pos + 8).ok_or_else(truncated)?;
        let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let kind = [head[4], head[5], head[6], head[7]];
        let end = pos.checked_add(12).and_then(|n| n.checked_add(length)).ok_or_else(truncated)?;
        if end > data.len() {
            return Err(truncated());
        }
        chunks.push(Chunk { kind, start: pos, end, body: (pos + 8, pos + 8 + length) });
        pos = end;
        if &kind == b"IEND" {
            return Ok(Parsed { chunks, end: pos });
        }
    }
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn inflate(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    ZlibDecoder::new(bytes).take(MAX_TEXT).read_to_end(&mut out).ok()?;
    Some(out)
}

fn clip(text: &str) -> String {
    let single: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.chars().count() <= MAX_VALUE_CHARS {
        single
    } else {
        format!("{}…", single.chars().take(MAX_VALUE_CHARS).collect::<String>())
    }
}

/// Nature d'un mot-clé de bloc texte.
fn keyword_kind(keyword: &str) -> Kind {
    match keyword.to_ascii_lowercase().as_str() {
        "author" | "artist" | "copyright" | "comment" | "description" | "title" | "disclaimer" | "warning" | "parameters" | "prompt" | "source" => Kind::Person,
        "software" => Kind::Software,
        "creation time" | "date:create" | "date:modify" | "date:timestamp" => Kind::Date,
        k if k.starts_with("raw profile type") => Kind::Hidden,
        _ => Kind::Technical,
    }
}

/// Mot-clé, texte : pour tEXt, zTXt et iTXt.
fn text_pair(kind: &[u8; 4], body: &[u8]) -> Option<(String, String)> {
    let nul = body.iter().position(|&b| b == 0)?;
    let keyword = latin1(&body[..nul]);
    let rest = body.get(nul + 1..)?;
    match kind {
        b"tEXt" => Some((keyword, latin1(rest))),
        b"zTXt" => Some((keyword, latin1(&inflate(rest.get(1..)?)?))),
        _ => {
            // iTXt : drapeau de compression, méthode, langue, mot-clé traduit, texte en UTF-8.
            let compressed = *rest.first()? == 1;
            let after = rest.get(2..)?;
            let lang_end = after.iter().position(|&b| b == 0)?;
            let after = after.get(lang_end + 1..)?;
            let translated_end = after.iter().position(|&b| b == 0)?;
            let text = after.get(translated_end + 1..)?;
            let bytes = if compressed { inflate(text)? } else { text.to_vec() };
            Some((keyword, String::from_utf8_lossy(&bytes).into_owned()))
        }
    }
}

pub fn read(data: &[u8]) -> Result<Report, String> {
    let parsed = parse(data)?;
    let mut report = Report::new(Format::Png);
    for chunk in &parsed.chunks {
        let body = chunk.body(data);
        match &chunk.kind {
            b"tEXt" | b"zTXt" | b"iTXt" => {
                let Some((keyword, text)) = text_pair(&chunk.kind, body) else { continue };
                if keyword == "XML:com.adobe.xmp" {
                    report.items.extend(xmp::read(text.as_bytes()));
                } else if keyword.to_ascii_lowercase().starts_with("raw profile type") {
                    report.add("PNG", keyword, tf!("profil de {}", "profile of {}", format_size(text.len() as u64)), Kind::Hidden);
                } else if !text.trim().is_empty() {
                    let kind = keyword_kind(&keyword);
                    report.add("PNG", keyword, clip(&text), kind);
                }
            }
            b"eXIf" => match tiff::parse(body) {
                Ok(exif) => {
                    if let Some(o) = exif.orientation.filter(|&o| o != 1) {
                        report.kept.push(tf!("Orientation de l'image : {}", "Image orientation: {}", tiff::orientation_text(o)));
                    }
                    report.items.extend(exif.items);
                }
                Err(e) => report.add("EXIF", tr("Bloc EXIF illisible", "Unreadable EXIF block"), e, Kind::Hidden),
            },
            b"tIME" if body.len() == 7 => {
                let year = u16::from_be_bytes([body[0], body[1]]);
                report.add("PNG", tr("Dernière modification", "Last modification"), format!("{year:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", body[2], body[3], body[4], body[5], body[6]), Kind::Date);
            }
            b"caBX" => report.add("PNG", tr("Identifiants de contenu (C2PA)", "Content credentials (C2PA)"), format_size(body.len() as u64), Kind::Hidden),
            b"iCCP" => report.kept.push(tr("Profil de couleur (ICC)", "Colour profile (ICC)").into()),
            _ => {}
        }
    }
    let trailing = data.len() - parsed.end;
    if trailing > 0 {
        report.add(
            "PNG",
            tr("Données après la fin de l'image", "Data after the end of the image"),
            tf!("{} (souvent un reste de l'image avant recadrage)", "{} (often a leftover of the image before cropping)", format_size(trailing as u64)),
            Kind::Hidden,
        );
    }
    Ok(report)
}

/// Blocs annexes que l'on garde : ils décrivent l'affichage de l'image (transparence, gamma, couleurs, animation).
fn is_kept(kind: &[u8; 4]) -> bool {
    // Un bloc critique (première lettre majuscule) est toujours gardé.
    if kind[0].is_ascii_uppercase() {
        return true;
    }
    matches!(kind, b"tRNS" | b"gAMA" | b"cHRM" | b"sRGB" | b"iCCP" | b"sBIT" | b"bKGD" | b"hIST" | b"pHYs" | b"sPLT" | b"acTL" | b"fcTL" | b"fdAT" | b"cICP" | b"mDCV" | b"cLLI")
}

fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(body);
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
}

pub fn clean(data: &[u8], keep_orientation: bool) -> Result<Vec<u8>, String> {
    let parsed = parse(data)?;
    let orientation = parsed.chunks.iter().find(|c| &c.kind == b"eXIf").and_then(|c| tiff::parse(c.body(data)).ok()).and_then(|e| e.orientation);
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(SIGNATURE);
    let mut orientation_written = false;
    for chunk in &parsed.chunks {
        // L'orientation se place avant les données de l'image, une seule fois.
        if &chunk.kind == b"IDAT" && !orientation_written {
            orientation_written = true;
            if let Some(value) = orientation.filter(|o| keep_orientation && (2..=8).contains(o)) {
                push_chunk(&mut out, b"eXIf", &tiff::orientation_only(value));
            }
        }
        if is_kept(&chunk.kind) {
            out.extend_from_slice(&data[chunk.start..chunk.end]);
        }
    }
    Ok(out)
}
