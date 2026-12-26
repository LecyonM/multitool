//! PDF : lecture des informations du document (titre, auteur, logiciel, dates) et du paquet XMP, et effacement
//! « sur place » : la longueur du fichier ne change pas, donc la table des références reste exacte.
//!
//! On ne réécrit jamais le PDF. Chaque dictionnaire d'informations (y compris les anciennes versions laissées par les
//! enregistrements incrémentaux) est vidé en le remplissant d'espaces, et chaque flux XMP non compressé est remplacé par
//! un paquet vide de même longueur. Quand ce n'est pas possible (fichier chiffré, informations rangées dans un flux
//! compressé), le fichier est refusé avec la raison, plutôt que de prétendre l'avoir nettoyé.

use std::io::Read;

use flate2::read::ZlibDecoder;
use multitool_core::i18n::tr;
use multitool_core::tf;
use regex::bytes::Regex;

use super::model::{Format, Kind, Report};
use super::xmp;

const MAX_OBJECTS: usize = 2_000_000;
/// Limite de lecture d'un flux compressé (flux d'objets ou XMP).
const MAX_INFLATED: u64 = 32 * 1024 * 1024;
const EMPTY_XMP: &[u8] = b"<?xpacket begin=\"\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?><x:xmpmeta xmlns:x=\"adobe:ns:meta/\"/><?xpacket end=\"w\"?>";

#[derive(Debug, Clone, PartialEq)]
enum Value {
    Text(Vec<u8>),
    Name(String),
    Reference(u32),
    Number(usize),
    Other,
}

struct Object {
    number: u32,
    /// Dictionnaire de l'objet (`<<` inclus jusqu'à `>>` inclus), s'il en a un.
    dict: Option<(usize, usize)>,
}

struct Stream {
    dict: Vec<(String, Value)>,
    data: (usize, usize),
}

fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0)
}

fn is_delimiter(b: u8) -> bool {
    matches!(b, b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%')
}

fn skip_space(data: &[u8], mut pos: usize) -> usize {
    while pos < data.len() {
        if is_space(data[pos]) {
            pos += 1;
        } else if data[pos] == b'%' {
            while pos < data.len() && data[pos] != b'\n' && data[pos] != b'\r' {
                pos += 1;
            }
        } else {
            break;
        }
    }
    pos
}

/// Fin (exclue) d'une chaîne littérale qui commence sur `(`.
fn string_end(data: &[u8], start: usize) -> Option<usize> {
    let (mut depth, mut pos) = (0usize, start);
    while pos < data.len() {
        match data[pos] {
            b'\\' => pos += 1,
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos + 1);
                }
            }
            _ => {}
        }
        pos += 1;
    }
    None
}

/// Fin (exclue) du dictionnaire qui commence sur `<<`.
fn dict_end(data: &[u8], start: usize) -> Option<usize> {
    let (mut depth, mut pos) = (0usize, start);
    while pos + 1 < data.len() {
        match (data[pos], data[pos + 1]) {
            (b'<', b'<') => {
                depth += 1;
                pos += 2;
            }
            (b'>', b'>') => {
                depth -= 1;
                pos += 2;
                if depth == 0 {
                    return Some(pos);
                }
            }
            (b'(', _) => pos = string_end(data, pos)?,
            (b'<', _) => pos += data[pos..].iter().position(|&b| b == b'>')? + 1,
            (b'%', _) => pos = skip_space(data, pos),
            _ => pos += 1,
        }
    }
    None
}

fn unescape(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] != b'\\' {
            out.push(raw[i]);
            i += 1;
            continue;
        }
        i += 1;
        match raw.get(i) {
            Some(b'n') => out.push(b'\n'),
            Some(b'r') => out.push(b'\r'),
            Some(b't') => out.push(b'\t'),
            Some(b'b') => out.push(8),
            Some(b'f') => out.push(12),
            Some(b'\r') => {
                if raw.get(i + 1) == Some(&b'\n') {
                    i += 1;
                }
            }
            Some(b'\n') => {}
            Some(d @ b'0'..=b'7') => {
                let mut value = (d - b'0') as u32;
                let mut used = 1;
                while used < 3 && matches!(raw.get(i + used), Some(b'0'..=b'7')) {
                    value = value * 8 + (raw[i + used] - b'0') as u32;
                    used += 1;
                }
                out.push(value as u8);
                i += used - 1;
            }
            Some(&other) => out.push(other),
            None => {}
        }
        i += 1;
    }
    out
}

fn hex_string(raw: &[u8]) -> Vec<u8> {
    let digits: Vec<u8> = raw.iter().filter_map(|&b| (b as char).to_digit(16).map(|d| d as u8)).collect();
    digits.chunks(2).map(|c| c[0] * 16 + c.get(1).copied().unwrap_or(0)).collect()
}

fn parse_value(data: &[u8], pos: usize, end: usize) -> Option<(Value, usize)> {
    let pos = skip_space(data, pos);
    match *data.get(pos)? {
        b'(' => {
            let stop = string_end(data, pos)?;
            Some((Value::Text(unescape(&data[pos + 1..stop - 1])), stop))
        }
        b'<' if data.get(pos + 1) == Some(&b'<') => Some((Value::Other, dict_end(data, pos)?)),
        b'<' => {
            let stop = pos + data[pos..].iter().position(|&b| b == b'>')? + 1;
            Some((Value::Text(hex_string(&data[pos + 1..stop - 1])), stop))
        }
        b'/' => {
            let stop = (pos + 1..end).find(|&i| is_space(data[i]) || is_delimiter(data[i])).unwrap_or(end);
            Some((Value::Name(String::from_utf8_lossy(&data[pos + 1..stop]).into_owned()), stop))
        }
        b'[' => {
            let (mut depth, mut i) = (0usize, pos);
            while i < end {
                match data[i] {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some((Value::Other, i + 1));
                        }
                    }
                    b'(' => i = string_end(data, i)? - 1,
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let stop = (pos..end).find(|&i| is_space(data[i]) || is_delimiter(data[i])).unwrap_or(end);
            if stop == pos {
                return None;
            }
            // « 12 0 R » : référence indirecte.
            let word = std::str::from_utf8(&data[pos..stop]).ok()?;
            if let Ok(number) = word.parse::<u32>() {
                let p2 = skip_space(data, stop);
                let s2 = (p2..end).find(|&i| is_space(data[i]) || is_delimiter(data[i])).unwrap_or(end);
                let p3 = skip_space(data, s2);
                if s2 > p2 && data[p2..s2].iter().all(u8::is_ascii_digit) && data.get(p3) == Some(&b'R') {
                    return Some((Value::Reference(number), p3 + 1));
                }
            }
            match word.parse::<usize>() {
                Ok(n) => Some((Value::Number(n), stop)),
                Err(_) => Some((Value::Other, stop)),
            }
        }
    }
}

/// Paires clé/valeur de premier niveau d'un dictionnaire (`start` sur `<<`, `end` après `>>`).
fn pairs(data: &[u8], start: usize, end: usize) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    let mut pos = start + 2;
    let stop = end.saturating_sub(2);
    while pos < stop {
        pos = skip_space(data, pos);
        if pos >= stop || data[pos] != b'/' {
            break;
        }
        let Some((Value::Name(key), after)) = parse_value(data, pos, stop) else { break };
        let Some((value, next)) = parse_value(data, after, stop) else { break };
        out.push((key, value));
        pos = next;
    }
    out
}

fn get<'a>(dict: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    dict.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn is_name(dict: &[(String, Value)], key: &str, expected: &str) -> bool {
    matches!(get(dict, key), Some(Value::Name(n)) if n == expected)
}

// ---------------------------------------------------------------------------------------------------------------------------

struct Analysis {
    objects: Vec<Object>,
    info_numbers: Vec<u32>,
    encrypted: bool,
    signed: bool,
}

fn analyse(data: &[u8]) -> Result<Analysis, String> {
    if !data.windows(5).take(1024).any(|w| w == b"%PDF-") {
        return Err(tr("Ce n'est pas un PDF valide.", "This is not a valid PDF.").into());
    }
    let re = Regex::new(r"(?-u)(?:^|[\r\n])(\d{1,10})[ \t]+(\d{1,5})[ \t]+obj\b").map_err(|e| e.to_string())?;
    let mut objects = Vec::new();
    for caps in re.captures_iter(data) {
        if objects.len() >= MAX_OBJECTS {
            break;
        }
        let whole = caps.get(0).ok_or("regex")?;
        let number = std::str::from_utf8(&caps[1]).ok().and_then(|n| n.parse().ok()).unwrap_or(0);
        let body = skip_space(data, whole.end());
        let dict = (data.get(body..body + 2) == Some(b"<<")).then(|| dict_end(data, body).map(|e| (body, e))).flatten();
        objects.push(Object { number, dict });
    }
    let mut info_numbers = Vec::new();
    let mut encrypted = false;
    for dict in trailer_dictionaries(data, &objects) {
        encrypted |= get(&dict, "Encrypt").is_some();
        if let Some(Value::Reference(n)) = get(&dict, "Info") {
            if !info_numbers.contains(n) {
                info_numbers.push(*n);
            }
        }
    }
    let signed = find(data, b"/ByteRange", 0).is_some();
    Ok(Analysis { objects, info_numbers, encrypted, signed })
}

/// Dictionnaire de la section de références qui commence à `offset` : table « xref » suivie de « trailer »,
/// ou flux de références (PDF 1.5) dont le dictionnaire joue le même rôle.
fn section_dictionary(data: &[u8], offset: usize) -> Option<Vec<(String, Value)>> {
    let pos = skip_space(data, offset);
    if data.get(pos..pos + 4) == Some(b"xref") {
        let trailer = find(data, b"trailer", pos)?;
        let body = skip_space(data, trailer + 7);
        let end = dict_end(data, body)?;
        return Some(pairs(data, body, end));
    }
    let after_obj = find(data, b"obj", pos).filter(|&at| at < pos + 40)? + 3;
    let body = skip_space(data, after_obj);
    let end = dict_end(data, body)?;
    let dict = pairs(data, body, end);
    is_name(&dict, "Type", "XRef").then_some(dict)
}

/// Les dictionnaires « trailer » du fichier, du plus récent au plus ancien : on part du dernier « startxref » et on
/// remonte les sections précédentes (`/Prev`). Si cette chaîne est abîmée, repli sur les mots « trailer » en début de ligne.
fn trailer_dictionaries(data: &[u8], objects: &[Object]) -> Vec<Vec<(String, Value)>> {
    let mut chain = Vec::new();
    let tail_from = data.len().saturating_sub(4096);
    let last = data[tail_from..].windows(9).rposition(|w| w == b"startxref").map(|p| p + tail_from);
    let mut offset = last.and_then(|at| {
        let digits: String = data[skip_space(data, at + 9)..].iter().take_while(|b| b.is_ascii_digit()).map(|&b| b as char).collect();
        digits.parse::<usize>().ok()
    });
    let mut seen = Vec::new();
    while let Some(at) = offset.filter(|o| *o < data.len() && !seen.contains(o) && seen.len() < 64) {
        seen.push(at);
        let Some(dict) = section_dictionary(data, at) else { break };
        offset = match get(&dict, "Prev") {
            Some(Value::Number(p)) => Some(*p),
            _ => None,
        };
        chain.push(dict);
    }
    if !chain.is_empty() {
        return chain;
    }
    // Repli : « trailer » au début d'une ligne, et objets de type XRef.
    let mut from = 0;
    while let Some(at) = find(data, b"trailer", from) {
        from = at + 7;
        if at > 0 && matches!(data[at - 1], b'\n' | b'\r') {
            if let Some(dict) = section_dictionary_at_trailer(data, from) {
                chain.push(dict);
            }
        }
    }
    for object in objects {
        if let Some((s, e)) = object.dict {
            let dict = pairs(data, s, e);
            if is_name(&dict, "Type", "XRef") {
                chain.push(dict);
            }
        }
    }
    chain
}

fn section_dictionary_at_trailer(data: &[u8], after_keyword: usize) -> Option<Vec<(String, Value)>> {
    let body = skip_space(data, after_keyword);
    let end = (data.get(body..body + 2) == Some(b"<<")).then(|| dict_end(data, body)).flatten()?;
    Some(pairs(data, body, end))
}

fn find(data: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    data.get(from..)?.windows(needle.len()).position(|w| w == needle).map(|p| p + from)
}

/// Flux de l'objet dont le dictionnaire se termine en `dict_end`.
fn stream_of(data: &[u8], dict: (usize, usize)) -> Option<Stream> {
    let pairs = pairs(data, dict.0, dict.1);
    let mut pos = skip_space(data, dict.1);
    if data.get(pos..pos + 6) != Some(b"stream") {
        return None;
    }
    pos += 6;
    if data.get(pos) == Some(&b'\r') {
        pos += 1;
    }
    if data.get(pos) == Some(&b'\n') {
        pos += 1;
    }
    // Longueur annoncée si elle est exacte (suivie de « endstream »), sinon recherche de « endstream ».
    let declared = match get(&pairs, "Length") {
        Some(Value::Number(n)) => Some(*n).filter(|&n| data.get(pos + n..).is_some_and(|rest| rest[skip_space(rest, 0)..].starts_with(b"endstream"))),
        _ => None,
    };
    let end = declared.map(|n| pos + n).or_else(|| {
        let mut end = find(data, b"endstream", pos)?;
        if end > pos && data[end - 1] == b'\n' {
            end -= 1;
        }
        if end > pos && data[end - 1] == b'\r' {
            end -= 1;
        }
        Some(end)
    })?;
    Some(Stream { dict: pairs, data: (pos, end) })
}

// ---------------------------------------------------------------------------------------------------------------------------
// Lecture

fn decode_text(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    bytes.iter().map(|&b| b as char).collect()
}

/// `D:20240131154500+01'00'` → `2024-01-31 15:45:00 +01:00`.
fn pdf_date(text: &str) -> String {
    let digits = text.trim().trim_start_matches("D:");
    let numeric: String = digits.chars().take_while(char::is_ascii_digit).collect();
    if numeric.len() < 8 {
        return text.to_string();
    }
    let part = |from: usize, len: usize, default: &str| numeric.get(from..from + len).unwrap_or(default).to_string();
    let mut out = format!("{}-{}-{} {}:{}:{}", part(0, 4, "0000"), part(4, 2, "01"), part(6, 2, "01"), part(8, 2, "00"), part(10, 2, "00"), part(12, 2, "00"));
    let zone = &digits[numeric.len()..];
    if let Some(sign) = zone.chars().next().filter(|c| matches!(c, '+' | '-')) {
        let z: String = zone[1..].chars().filter(char::is_ascii_digit).collect();
        if z.len() >= 2 {
            out.push_str(&format!(" {sign}{}:{}", &z[..2], z.get(2..4).unwrap_or("00")));
        }
    } else if zone.starts_with('Z') {
        out.push_str(" UTC");
    }
    out
}

fn info_kind(key: &str) -> (String, Kind) {
    match key {
        "Title" => (tr("Titre", "Title").into(), Kind::Person),
        "Author" => (tr("Auteur", "Author").into(), Kind::Person),
        "Subject" => (tr("Sujet", "Subject").into(), Kind::Person),
        "Keywords" => (tr("Mots-clés", "Keywords").into(), Kind::Person),
        "Creator" => (tr("Créé avec", "Created with").into(), Kind::Software),
        "Producer" => (tr("Converti par", "Converted by").into(), Kind::Software),
        "CreationDate" => (tr("Date de création", "Creation date").into(), Kind::Date),
        "ModDate" => (tr("Date de modification", "Modification date").into(), Kind::Date),
        "Trapped" => ("Trapped".into(), Kind::Technical),
        other => (other.to_string(), Kind::Person),
    }
}

fn read_info(report: &mut Report, data: &[u8], dict: (usize, usize)) {
    for (key, value) in pairs(data, dict.0, dict.1) {
        let Value::Text(bytes) = value else { continue };
        let text = decode_text(&bytes);
        if text.trim().is_empty() {
            continue;
        }
        let (name, kind) = info_kind(&key);
        let shown = if kind == Kind::Date { pdf_date(&text) } else { text.trim().chars().take(300).collect() };
        report.add("PDF", name, shown, kind);
    }
}

/// Dictionnaire d'informations rangé dans un flux d'objets compressé (PDF 1.5 et suivants) : lisible, pas effaçable ici.
fn info_in_object_stream(data: &[u8], analysis: &Analysis, wanted: u32) -> Option<Vec<(String, Value)>> {
    for object in &analysis.objects {
        let Some(dict) = object.dict else { continue };
        let Some(stream) = stream_of(data, dict) else { continue };
        if !is_name(&stream.dict, "Type", "ObjStm") {
            continue;
        }
        let (Some(Value::Number(number)), Some(Value::Number(first))) = (get(&stream.dict, "N"), get(&stream.dict, "First")) else { continue };
        let (number, first) = (*number, *first);
        let mut inflated = Vec::new();
        ZlibDecoder::new(&data[stream.data.0..stream.data.1]).take(MAX_INFLATED).read_to_end(&mut inflated).ok()?;
        let header = std::str::from_utf8(inflated.get(..first.min(inflated.len()))?).ok()?;
        let numbers: Vec<usize> = header.split_whitespace().filter_map(|t| t.parse().ok()).collect();
        for i in 0..number.min(numbers.len() / 2) {
            if numbers[i * 2] == wanted as usize {
                let start = first + numbers[i * 2 + 1];
                let begin = skip_space(&inflated, start);
                let end = dict_end(&inflated, begin)?;
                return Some(pairs(&inflated, begin, end));
            }
        }
    }
    None
}

struct Findings {
    /// Dictionnaires d'informations à vider (toutes les versions).
    info_dicts: Vec<(usize, usize)>,
    info_in_stream: bool,
    /// Flux XMP : (début, fin) des données, et s'ils sont filtrés (compressés).
    xmp: Vec<((usize, usize), bool)>,
}

fn find_things(data: &[u8], analysis: &Analysis) -> Findings {
    let mut found = Findings { info_dicts: Vec::new(), info_in_stream: false, xmp: Vec::new() };
    for number in &analysis.info_numbers {
        let defs: Vec<(usize, usize)> = analysis.objects.iter().filter(|o| o.number == *number).filter_map(|o| o.dict).collect();
        if defs.is_empty() {
            found.info_in_stream |= info_in_object_stream(data, analysis, *number).is_some();
        }
        found.info_dicts.extend(defs);
    }
    for object in &analysis.objects {
        let Some(dict) = object.dict else { continue };
        let head = pairs(data, dict.0, dict.1);
        if !is_name(&head, "Type", "Metadata") {
            continue;
        }
        if let Some(stream) = stream_of(data, dict) {
            found.xmp.push((stream.data, get(&stream.dict, "Filter").is_some()));
        }
    }
    found
}

pub fn read(data: &[u8]) -> Result<Report, String> {
    let analysis = analyse(data)?;
    let mut report = Report::new(Format::Pdf);
    if analysis.encrypted {
        report.blocked = Some(tr("PDF chiffré : les informations ne sont pas lisibles et le fichier ne peut pas être nettoyé ici.", "Encrypted PDF: the information is unreadable and the file cannot be cleaned here.").into());
        return Ok(report);
    }
    let found = find_things(data, &analysis);
    // Informations « actuelles » : le dernier dictionnaire défini pour le numéro cité par le « trailer » le plus récent.
    if let Some(dict) = analysis.info_numbers.first().and_then(|n| analysis.objects.iter().rev().find(|o| o.number == *n)).and_then(|o| o.dict) {
        read_info(&mut report, data, dict);
    } else if let Some(number) = analysis.info_numbers.first() {
        if let Some(dict) = info_in_object_stream(data, &analysis, *number) {
            for (key, value) in dict {
                if let Value::Text(bytes) = value {
                    let text = decode_text(&bytes);
                    let (name, kind) = info_kind(&key);
                    let shown = if kind == Kind::Date { pdf_date(&text) } else { text.trim().chars().take(300).collect() };
                    if !text.trim().is_empty() {
                        report.add("PDF", name, shown, kind);
                    }
                }
            }
        }
    }
    let filled = found.info_dicts.iter().filter(|d| pairs(data, d.0, d.1).iter().any(|(_, v)| matches!(v, Value::Text(t) if !decode_text(t).trim().is_empty()))).count();
    if filled > 1 {
        report.add("PDF", tr("Anciennes versions des informations", "Older versions of the information"), tf!("{} (laissées par des enregistrements successifs)", "{} (left by successive saves)", filled - 1), Kind::Hidden);
    }
    for (range, filtered) in &found.xmp {
        let bytes = &data[range.0..range.1];
        if *filtered {
            let mut inflated = Vec::new();
            if ZlibDecoder::new(bytes).take(xmp::MAX_PACKET as u64).read_to_end(&mut inflated).is_ok() {
                report.items.extend(xmp::read(&inflated));
            }
        } else if bytes.len() <= xmp::MAX_PACKET {
            report.items.extend(xmp::read(bytes));
        }
    }
    report.items.dedup_by(|a, b| a.name == b.name && a.value == b.value && a.group == b.group);
    if found.info_in_stream {
        report.blocked = Some(tr("Les informations du document sont rangées dans un flux compressé : les effacer demanderait de réécrire tout le PDF, ce que cet outil ne fait pas.", "The document information is stored in a compressed stream: erasing it would mean rewriting the whole PDF, which this tool does not do.").into());
    } else if found.xmp.iter().any(|(_, filtered)| *filtered) {
        report.blocked = Some(tr("Le paquet XMP est compressé : l'effacer demanderait de réécrire le PDF, ce que cet outil ne fait pas.", "The XMP packet is compressed: erasing it would mean rewriting the PDF, which this tool does not do.").into());
    }
    if analysis.signed {
        report.cautions.push(tr("Ce PDF porte une signature numérique : la copie nettoyée ne sera plus signée (la modification invalide la signature).", "This PDF carries a digital signature: the cleaned copy will no longer be signed (changing the file invalidates the signature).").into());
    }
    report.left_alone.push(tr("annotations et commentaires, pièces jointes, texte et images du document", "annotations and comments, attachments, text and images of the document").into());
    Ok(report)
}

// ---------------------------------------------------------------------------------------------------------------------------
// Effacement

fn blank(data: &mut [u8], from: usize, to: usize) {
    data[from..to].fill(b' ');
}

/// Copie du PDF dont les informations et le paquet XMP sont effacés, à longueur égale.
pub fn clean(data: &[u8]) -> Result<Vec<u8>, String> {
    let report = read(data)?;
    if let Some(reason) = report.blocked {
        return Err(reason);
    }
    let analysis = analyse(data)?;
    let found = find_things(data, &analysis);
    let mut out = data.to_vec();
    for (start, end) in &found.info_dicts {
        blank(&mut out, start + 2, end - 2);
    }
    for (range, _) in &found.xmp {
        blank(&mut out, range.0, range.1);
        let keep = EMPTY_XMP.len().min(range.1 - range.0);
        if keep == EMPTY_XMP.len() {
            out[range.0..range.0 + keep].copy_from_slice(EMPTY_XMP);
        }
    }
    Ok(out)
}
