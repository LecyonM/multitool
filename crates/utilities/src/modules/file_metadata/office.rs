//! Documents Office (.docx, .xlsx, .pptx…) et LibreOffice (.odt, .ods, .odp…) : propriétés du document, miniature,
//! images intégrées. La copie nettoyée est une nouvelle archive : les autres éléments sont recopiés tels quels
//! (même compression, même ordre, `mimetype` d'abord et non compressé), seuls les éléments d'information sont remplacés.

use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

use multitool_core::format_size;
use multitool_core::i18n::tr;
use multitool_core::tf;
use regex::Regex;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use super::model::{Format, Kind, Report};
use super::xmlflat::flatten;
use super::{images, model::Item};

/// Un élément d'information est lu jusqu'à cette taille ; les images intégrées jusqu'à la suivante.
const MAX_XML: u64 = 8 * 1024 * 1024;
const MAX_IMAGE: u64 = 64 * 1024 * 1024;
const MAX_MEDIA: usize = 500;

const CORE: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>"#;
const APP: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>"#;
const CUSTOM: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>"#;
const ODF_META: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/" office:version="1.3"><office:meta/></office:document-meta>"#;

type Archive = ZipArchive<File>;

fn open(path: &Path) -> Result<Archive, String> {
    let file = File::open(path).map_err(|e| e.to_string())?;
    ZipArchive::new(file).map_err(|_| tr("Ce n'est pas un document Office ou LibreOffice valide.", "This is not a valid Office or LibreOffice document.").to_string())
}

fn read_entry(archive: &mut Archive, name: &str, max: u64) -> Option<Vec<u8>> {
    let mut entry = archive.by_name(name).ok()?;
    let mut out = Vec::new();
    entry.by_ref().take(max).read_to_end(&mut out).ok()?;
    Some(out)
}

fn names(archive: &Archive) -> Vec<String> {
    archive.file_names().map(str::to_string).collect()
}

/// Format du document, d'après son contenu.
pub fn detect(path: &Path) -> Option<Format> {
    let mut archive = open(path).ok()?;
    classify(&mut archive)
}

fn classify(archive: &mut Archive) -> Option<Format> {
    if let Some(mime) = read_entry(archive, "mimetype", 256) {
        if String::from_utf8_lossy(&mime).trim().starts_with("application/vnd.oasis.opendocument") {
            return Some(Format::OpenDocument);
        }
    }
    archive.by_name("[Content_Types].xml").is_ok().then_some(Format::OoXml)
}

fn lower(name: &str) -> String {
    name.to_ascii_lowercase()
}

fn is_thumbnail(name: &str) -> bool {
    let n = lower(name);
    !n.ends_with('/') && (n.starts_with("docprops/thumbnail.") || n.starts_with("thumbnails/"))
}

fn is_media(name: &str) -> bool {
    let n = lower(name);
    (n.contains("/media/") || n.starts_with("pictures/")) && (n.ends_with(".jpg") || n.ends_with(".jpeg") || n.ends_with(".png") || n.ends_with(".webp"))
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn core_info(name: &str) -> Option<(String, Kind)> {
    Some(match local(name) {
        "creator" => (tr("Auteur", "Author").into(), Kind::Person),
        "lastModifiedBy" => (tr("Dernier auteur des modifications", "Last modified by").into(), Kind::Person),
        "title" => (tr("Titre", "Title").into(), Kind::Person),
        "subject" => (tr("Sujet", "Subject").into(), Kind::Person),
        "description" => (tr("Commentaires", "Comments").into(), Kind::Person),
        "keywords" => (tr("Mots-clés", "Keywords").into(), Kind::Person),
        "category" => (tr("Catégorie", "Category").into(), Kind::Person),
        "contentStatus" => (tr("État du contenu", "Content status").into(), Kind::Person),
        "created" => (tr("Date de création", "Creation date").into(), Kind::Date),
        "modified" => (tr("Date de modification", "Modification date").into(), Kind::Date),
        "lastPrinted" => (tr("Dernière impression", "Last printed").into(), Kind::Date),
        "revision" => (tr("Numéro de révision", "Revision number").into(), Kind::Technical),
        _ => return None,
    })
}

fn app_info(name: &str) -> Option<(String, Kind)> {
    Some(match name {
        "Application" => (tr("Application", "Application").into(), Kind::Software),
        "AppVersion" => (tr("Version de l'application", "Application version").into(), Kind::Software),
        "Company" => (tr("Société", "Company").into(), Kind::Person),
        "Manager" => (tr("Responsable", "Manager").into(), Kind::Person),
        "Template" => (tr("Modèle", "Template").into(), Kind::Person),
        "HyperlinkBase" => (tr("Base des liens", "Hyperlink base").into(), Kind::Person),
        "TotalTime" => (tr("Temps total d'édition (minutes)", "Total editing time (minutes)").into(), Kind::Technical),
        _ => return None,
    })
}

fn odf_info(name: &str) -> Option<(String, Kind)> {
    Some(match name {
        "meta:initial-creator" => (tr("Premier auteur", "Initial creator").into(), Kind::Person),
        "dc:creator" => (tr("Dernier auteur des modifications", "Last modified by").into(), Kind::Person),
        "dc:title" => (tr("Titre", "Title").into(), Kind::Person),
        "dc:subject" => (tr("Sujet", "Subject").into(), Kind::Person),
        "dc:description" => (tr("Commentaires", "Comments").into(), Kind::Person),
        "meta:keyword" => (tr("Mots-clés", "Keywords").into(), Kind::Person),
        "meta:creation-date" => (tr("Date de création", "Creation date").into(), Kind::Date),
        "dc:date" => (tr("Date de modification", "Modification date").into(), Kind::Date),
        "meta:print-date" => (tr("Dernière impression", "Last printed").into(), Kind::Date),
        "meta:generator" => (tr("Logiciel", "Software").into(), Kind::Software),
        "meta:editing-duration" => (tr("Durée d'édition", "Editing duration").into(), Kind::Technical),
        "meta:editing-cycles" => (tr("Nombre d'enregistrements", "Number of saves").into(), Kind::Technical),
        _ => return None,
    })
}

fn add_leaves(report: &mut Report, xml: &str, group: &str, info: fn(&str) -> Option<(String, Kind)>) {
    let (leaves, _) = flatten(xml);
    for leaf in leaves {
        if leaf.value.is_empty() {
            continue;
        }
        if let Some((name, kind)) = info(&leaf.name) {
            report.add(group, name, leaf.value.chars().take(300).collect::<String>(), kind);
        }
    }
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

fn strip_tags(text: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in text.chars() {
        match c {
            '<' => inside = true,
            '>' => inside = false,
            c if !inside => out.push(c),
            _ => {}
        }
    }
    unescape(out.trim())
}

fn custom_properties(report: &mut Report, xml: &str) {
    let Ok(re) = Regex::new(r#"(?s)<property\b[^>]*\bname="([^"]*)"[^>]*>(.*?)</property>"#) else { return };
    for caps in re.captures_iter(xml) {
        let value = strip_tags(&caps[2]);
        if !value.is_empty() {
            report.add("Document", tf!("Propriété personnalisée « {} »", "Custom property “{}”", unescape(&caps[1])), value.chars().take(300).collect::<String>(), Kind::Person);
        }
    }
}

fn odf_user_defined(report: &mut Report, xml: &str) {
    let Ok(re) = Regex::new(r#"(?s)<meta:user-defined\b[^>]*\bmeta:name="([^"]*)"[^>]*>(.*?)</meta:user-defined>"#) else { return };
    for caps in re.captures_iter(xml) {
        let value = strip_tags(&caps[2]);
        if !value.is_empty() {
            report.add("Document", tf!("Propriété personnalisée « {} »", "Custom property “{}”", unescape(&caps[1])), value.chars().take(300).collect::<String>(), Kind::Person);
        }
    }
}

/// Auteurs de commentaires et de révisions : présents dans le contenu, que cet outil ne modifie pas.
fn review_authors(archive: &mut Archive, format: Format, all: &[String]) -> Vec<String> {
    let mut authors: Vec<String> = Vec::new();
    let mut gather = |re: &str, text: &str| {
        if let Ok(re) = Regex::new(re) {
            for caps in re.captures_iter(text) {
                let name = unescape(caps[1].trim());
                if !name.is_empty() && !authors.contains(&name) {
                    authors.push(name);
                }
            }
        }
    };
    for name in all {
        let n = lower(name);
        let pattern = match format {
            Format::OoXml if n.starts_with("word/") && n.ends_with(".xml") && !n.contains("/_rels/") => r#"w:author="([^"]*)""#,
            Format::OoXml if n.starts_with("xl/comments") => r"<author>([^<]*)</author>",
            Format::OoXml if n.starts_with("ppt/commentauthors") => r#"\bname="([^"]*)""#,
            Format::OpenDocument if n == "content.xml" => r"<dc:creator>([^<]*)</dc:creator>",
            _ => continue,
        };
        if let Some(bytes) = read_entry(archive, name, MAX_XML) {
            gather(pattern, &String::from_utf8_lossy(&bytes));
        }
    }
    authors.truncate(20);
    authors
}

pub fn read(path: &Path) -> Result<Report, String> {
    let mut archive = open(path)?;
    let format = classify(&mut archive).ok_or_else(|| tr("Ce zip n'est pas un document Office ou LibreOffice.", "This zip is not an Office or LibreOffice document.").to_string())?;
    let all = names(&archive);
    let mut report = Report::new(format);
    for name in &all {
        let n = lower(name);
        let text = |archive: &mut Archive| read_entry(archive, name, MAX_XML).map(|b| String::from_utf8_lossy(&b).into_owned());
        match (format, n.as_str()) {
            (Format::OoXml, "docprops/core.xml") => add_leaves(&mut report, &text(&mut archive).unwrap_or_default(), "Document", core_info),
            (Format::OoXml, "docprops/app.xml") => add_leaves(&mut report, &text(&mut archive).unwrap_or_default(), "Document", app_info),
            (Format::OoXml, "docprops/custom.xml") => custom_properties(&mut report, &text(&mut archive).unwrap_or_default()),
            (Format::OpenDocument, "meta.xml") => {
                let xml = text(&mut archive).unwrap_or_default();
                add_leaves(&mut report, &xml, "Document", odf_info);
                odf_user_defined(&mut report, &xml);
            }
            _ => {}
        }
    }
    for name in all.iter().filter(|n| is_thumbnail(n)) {
        let size = archive.by_name(name).map(|e| e.size()).unwrap_or(0);
        report.add("Document", tr("Miniature du document", "Document thumbnail"), format!("{name} ({})", format_size(size)), Kind::Hidden);
    }
    embedded_images(&mut archive, &all, &mut report);
    let authors = review_authors(&mut archive, format, &all);
    if !authors.is_empty() {
        report.left_alone.push(tf!("auteurs des commentaires et des révisions : {}", "authors of comments and tracked changes: {}", authors.join(", ")));
    }
    report.left_alone.push(tr("texte, images visibles, noms de fichiers dans les liens et les pièces jointes du document", "text, visible images, file names in links and attachments of the document").into());
    Ok(report)
}

/// Métadonnées des images intégrées (les photos collées dans un document gardent leur position GPS).
fn embedded_images(archive: &mut Archive, all: &[String], report: &mut Report) {
    for name in all.iter().filter(|n| is_media(n)).take(MAX_MEDIA) {
        let Some(data) = read_entry(archive, name, MAX_IMAGE) else { continue };
        let Some(format) = images::sniff(&data) else { continue };
        let Ok(found) = images::read(format, &data) else { continue };
        let group = tf!("Image intégrée : {}", "Embedded image: {}", name.rsplit('/').next().unwrap_or(name));
        report.items.extend(found.items.into_iter().map(|i| Item { group: group.clone(), ..i }));
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Nettoyage

fn replacement(format: Format, name: &str) -> Option<&'static str> {
    match (format, lower(name).as_str()) {
        (Format::OoXml, "docprops/core.xml") => Some(CORE),
        (Format::OoXml, "docprops/app.xml") => Some(APP),
        (Format::OoXml, "docprops/custom.xml") => Some(CUSTOM),
        (Format::OpenDocument, "meta.xml") => Some(ODF_META),
        _ => None,
    }
}

/// Retire des relations et du manifeste ce qui désignait la miniature supprimée.
fn tidy_references(format: Format, name: &str, bytes: &[u8]) -> Option<Vec<u8>> {
    let n = lower(name);
    let pattern = match (format, n.as_str()) {
        (Format::OoXml, "_rels/.rels") => r#"<Relationship\b[^>]*/metadata/thumbnail"[^>]*/>"#,
        (Format::OpenDocument, "meta-inf/manifest.xml") => r#"<manifest:file-entry\b[^>]*manifest:full-path="Thumbnails/[^"]*"[^>]*/>"#,
        _ => return None,
    };
    let text = String::from_utf8_lossy(bytes);
    let re = Regex::new(pattern).ok()?;
    re.is_match(&text).then(|| re.replace_all(&text, "").into_owned().into_bytes())
}

fn options(method: CompressionMethod) -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(method)
}

/// Écrit dans `out` une copie de `src` sans les propriétés du document, sa miniature ni les métadonnées des images intégrées.
pub fn clean(src: &Path, out: &Path, keep_orientation: bool) -> Result<(), String> {
    let mut archive = open(src)?;
    let format = classify(&mut archive).ok_or_else(|| tr("Ce zip n'est pas un document Office ou LibreOffice.", "This zip is not an Office or LibreOffice document.").to_string())?;
    let file = File::create(out).map_err(|e| e.to_string())?;
    let mut writer = ZipWriter::new(file);
    for index in 0..archive.len() {
        let name = archive.by_index_raw(index).map_err(|e| e.to_string())?.name().to_string();
        if is_thumbnail(&name) {
            continue;
        }
        if let Some(xml) = replacement(format, &name) {
            writer.start_file(name.as_str(), options(CompressionMethod::Deflated)).map_err(|e| e.to_string())?;
            writer.write_all(xml.as_bytes()).map_err(|e| e.to_string())?;
            continue;
        }
        if let Some(rewritten) = rewrite_entry(&mut archive, format, &name, keep_orientation) {
            writer.start_file(name.as_str(), options(CompressionMethod::Deflated)).map_err(|e| e.to_string())?;
            writer.write_all(&rewritten).map_err(|e| e.to_string())?;
            continue;
        }
        let entry = archive.by_index_raw(index).map_err(|e| e.to_string())?;
        writer.raw_copy_file(entry).map_err(|e| e.to_string())?;
    }
    writer.finish().map_err(|e| e.to_string())?;
    Ok(())
}

/// Contenu modifié d'un élément (relations, manifeste, image intégrée) ; `None` pour le recopier tel quel.
fn rewrite_entry(archive: &mut Archive, format: Format, name: &str, keep_orientation: bool) -> Option<Vec<u8>> {
    if is_media(name) {
        let data = read_entry(archive, name, MAX_IMAGE)?;
        let image = images::sniff(&data)?;
        let cleaned = images::clean(image, &data, keep_orientation).ok()?;
        return (cleaned != data).then_some(cleaned);
    }
    let n = lower(name);
    if n == "_rels/.rels" || n == "meta-inf/manifest.xml" {
        let data = read_entry(archive, name, MAX_XML)?;
        return tidy_references(format, name, &data);
    }
    None
}

/// Vérifie que tous les éléments de l'original qui ne devaient pas changer se retrouvent à l'identique dans la copie
/// (même nom, même somme de contrôle). Renvoie leur nombre.
pub fn verify_untouched(original: &Path, cleaned: &Path) -> Result<usize, String> {
    let mut before = open(original)?;
    let mut after = open(cleaned)?;
    let format = classify(&mut before).ok_or("format")?;
    let mut crcs: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for index in 0..after.len() {
        let entry = after.by_index_raw(index).map_err(|e| e.to_string())?;
        crcs.insert(entry.name().to_string(), entry.crc32());
    }
    let mut same = 0;
    for index in 0..before.len() {
        let entry = before.by_index_raw(index).map_err(|e| e.to_string())?;
        let name = entry.name().to_string();
        let crc = entry.crc32();
        drop(entry);
        let touched = is_thumbnail(&name) || replacement(format, &name).is_some() || is_media(&name) || matches!(lower(&name).as_str(), "_rels/.rels" | "meta-inf/manifest.xml");
        if touched || name.ends_with('/') {
            continue;
        }
        let twin = crcs.get(&name).ok_or_else(|| tf!("l'élément « {name} » manque dans la copie", "item “{name}” is missing from the copy"))?;
        if *twin != crc {
            return Err(tf!("l'élément « {name} » a changé", "item “{name}” changed"));
        }
        same += 1;
    }
    Ok(same)
}
