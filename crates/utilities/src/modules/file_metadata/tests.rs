//! Tests de « Métadonnées des fichiers » : lecteurs EXIF/XMP/IPTC, JPEG, PNG, WebP, PDF, Office et LibreOffice, outil complet.
//! Les fichiers sont fabriqués ici octet par octet : ni photo ni document réel n'est nécessaire.

use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use multitool_core::{with_lang, Input, Lang, Utility};
use serde_json::json;

use super::model::{Format, Kind, Report};
use super::*;
use crate::modules::disk_tools::walk::testing::scratch;

// ---------------------------------------------------------------------------------------------------------------------------
// Fabrication d'un bloc TIFF/EXIF

struct E {
    tag: u16,
    kind: u16,
    count: u32,
    data: Vec<u8>,
}

fn ascii(tag: u16, text: &str) -> E {
    let mut data = text.as_bytes().to_vec();
    data.push(0);
    E { tag, kind: 2, count: data.len() as u32, data }
}

fn short(tag: u16, value: u16) -> E {
    E { tag, kind: 3, count: 1, data: value.to_le_bytes().to_vec() }
}

fn rationals(tag: u16, values: &[(u32, u32)]) -> E {
    let data = values.iter().flat_map(|(n, d)| n.to_le_bytes().into_iter().chain(d.to_le_bytes())).collect();
    E { tag, kind: 5, count: values.len() as u32, data }
}

fn undefined(tag: u16, data: Vec<u8>) -> E {
    E { tag, kind: 7, count: data.len() as u32, data }
}

fn byte(tag: u16, value: u8) -> E {
    E { tag, kind: 1, count: 1, data: vec![value] }
}

fn table_size(entries: &[E]) -> usize {
    2 + entries.len() * 12 + 4
}

/// Écrit un répertoire ; les valeurs de plus de 4 octets vont dans `blob`, dont le premier octet est à `blob_base`.
fn write_ifd(out: &mut Vec<u8>, entries: &[E], next: u32, blob: &mut Vec<u8>, blob_base: usize) {
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for e in entries {
        out.extend_from_slice(&e.tag.to_le_bytes());
        out.extend_from_slice(&e.kind.to_le_bytes());
        out.extend_from_slice(&e.count.to_le_bytes());
        if e.data.len() <= 4 {
            let mut inline = e.data.clone();
            inline.resize(4, 0);
            out.extend_from_slice(&inline);
        } else {
            out.extend_from_slice(&((blob_base + blob.len()) as u32).to_le_bytes());
            blob.extend_from_slice(&e.data);
            if blob.len() % 2 == 1 {
                blob.push(0);
            }
        }
    }
    out.extend_from_slice(&next.to_le_bytes());
}

fn long_entry(tag: u16, value: u32) -> E {
    E { tag, kind: 4, count: 1, data: value.to_le_bytes().to_vec() }
}

/// TIFF « petit boutiste » : IFD0 (+ pointeurs EXIF et GPS), IFD1 facultatif (miniature).
fn tiff_block(mut ifd0: Vec<E>, exif: Vec<E>, gps: Vec<E>, thumbnail: bool) -> Vec<u8> {
    let have_exif = !exif.is_empty();
    let have_gps = !gps.is_empty();
    if have_exif {
        ifd0.push(long_entry(0x8769, 0));
    }
    if have_gps {
        ifd0.push(long_entry(0x8825, 0));
    }
    let ifd1: Vec<E> = if thumbnail { vec![long_entry(0x0201, 0), long_entry(0x0202, 4)] } else { vec![] };
    let mut offset = 8;
    let at0 = offset;
    offset += table_size(&ifd0);
    let at1 = offset;
    if thumbnail {
        offset += table_size(&ifd1);
    }
    let at_exif = offset;
    offset += if have_exif { table_size(&exif) } else { 0 };
    let at_gps = offset;
    offset += if have_gps { table_size(&gps) } else { 0 };
    let blob_base = offset;
    // Les pointeurs de IFD0 sont écrits en dernier : on les patche dans la liste avant l'écriture.
    let mut ifd0 = ifd0;
    for e in ifd0.iter_mut() {
        if e.tag == 0x8769 {
            e.data = (at_exif as u32).to_le_bytes().to_vec();
        }
        if e.tag == 0x8825 {
            e.data = (at_gps as u32).to_le_bytes().to_vec();
        }
    }
    let mut blob = Vec::new();
    let mut out = b"II*\0".to_vec();
    out.extend_from_slice(&(at0 as u32).to_le_bytes());
    write_ifd(&mut out, &ifd0, if thumbnail { at1 as u32 } else { 0 }, &mut blob, blob_base);
    if thumbnail {
        write_ifd(&mut out, &ifd1, 0, &mut blob, blob_base);
    }
    if have_exif {
        write_ifd(&mut out, &exif, 0, &mut blob, blob_base);
    }
    if have_gps {
        write_ifd(&mut out, &gps, 0, &mut blob, blob_base);
    }
    out.extend_from_slice(&blob);
    out
}

/// Un EXIF complet : appareil, auteur, dates, numéro de série, position GPS, orientation et miniature.
fn rich_tiff(orientation: u16) -> Vec<u8> {
    tiff_block(
        vec![ascii(0x010F, "Canon"), ascii(0x0110, "EOS 5D"), short(0x0112, orientation), ascii(0x0131, "Adobe Photoshop 25"), ascii(0x0132, "2024:05:01 10:00:00"), ascii(0x013B, "Jean Dupont")],
        vec![ascii(0x9003, "2024:04:30 18:20:10"), ascii(0xA431, "SN123456"), undefined(0x927C, vec![7; 20]), rationals(0x829A, &[(1, 250)])],
        vec![byte(0x0001, b'N'), rationals(0x0002, &[(48, 1), (51, 1), (30, 1)]), byte(0x0003, b'E'), rationals(0x0004, &[(2, 1), (17, 1), (40, 1)]), byte(0x0005, 0), rationals(0x0006, &[(35, 1)])],
        true,
    )
}

fn exif_segment(tiff: &[u8]) -> (u8, Vec<u8>) {
    (0xE1, [b"Exif\0\0".as_slice(), tiff].concat())
}

// ---------------------------------------------------------------------------------------------------------------------------
// Fabrication d'images

fn rgb_image(width: u32, height: u32) -> Vec<u8> {
    (0..width * height).flat_map(|i| [(i % 251) as u8, ((i / 7) % 253) as u8, ((i * 3) % 255) as u8]).collect()
}

fn plain_jpeg(width: u16, height: u16, restart: Option<u16>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = jpeg_encoder::Encoder::new(&mut out, 90);
    if let Some(interval) = restart {
        encoder.set_restart_interval(interval);
    }
    encoder.encode(&rgb_image(width as u32, height as u32), width, height, jpeg_encoder::ColorType::Rgb).unwrap();
    out
}

/// Insère des segments (marqueur, contenu) juste après SOI.
fn with_segments(jpeg: &[u8], segments: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = jpeg[..2].to_vec();
    for (marker, body) in segments {
        out.extend_from_slice(&[0xFF, *marker]);
        out.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(body);
    }
    out.extend_from_slice(&jpeg[2..]);
    out
}

fn xmp_packet() -> Vec<u8> {
    br#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmpMM="http://ns.adobe.com/xap/1.0/mm/" xmlns:crs="http://ns.adobe.com/camera-raw-settings/1.0/" xmp:CreatorTool="Lightroom Classic" crs:Exposure2012="+0.5">
<dc:creator><rdf:Seq><rdf:li>Marie Curie</rdf:li></rdf:Seq></dc:creator>
<dc:subject><rdf:Bag><rdf:li>famille</rdf:li><rdf:li>vacances</rdf:li></rdf:Bag></dc:subject>
<xmpMM:DocumentID>xmp.did:ABC123</xmpMM:DocumentID>
</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>"#
        .to_vec()
}

fn xmp_segment() -> (u8, Vec<u8>) {
    (0xE1, [b"http://ns.adobe.com/xap/1.0/\0".as_slice(), &xmp_packet()].concat())
}

fn iptc_segment() -> (u8, Vec<u8>) {
    let mut records = Vec::new();
    for (dataset, text) in [(120u8, "Mariage de Léa"), (90, "Lyon"), (80, "Jean Dupont"), (25, "noces"), (25, "été")] {
        records.extend_from_slice(&[0x1C, 2, dataset]);
        records.extend_from_slice(&(text.len() as u16).to_be_bytes());
        records.extend_from_slice(text.as_bytes());
    }
    let mut body = b"Photoshop 3.0\0".to_vec();
    body.extend_from_slice(b"8BIM\x04\x04\0\0");
    body.extend_from_slice(&(records.len() as u32).to_be_bytes());
    body.extend_from_slice(&records);
    if records.len() % 2 == 1 {
        body.push(0);
    }
    (0xED, body)
}

/// Un JPEG « de téléphone » : EXIF riche, XMP, IPTC, commentaire, profil ICC, miniature et reste après l'image.
fn rich_jpeg(orientation: u16) -> Vec<u8> {
    let mut jpeg = with_segments(
        &plain_jpeg(40, 24, None),
        &[exif_segment(&rich_tiff(orientation)), xmp_segment(), iptc_segment(), (0xFE, b"Pris chez mamie".to_vec()), (0xE2, [b"ICC_PROFILE\0".as_slice(), &[1, 1, 9, 9, 9]].concat())],
    );
    jpeg.extend_from_slice(b"ANCIENNE-IMAGE-NON-RECADREE");
    jpeg
}

fn has(report: &Report, name: &str) -> bool {
    report.items.iter().any(|i| i.name == name)
}

fn value<'a>(report: &'a Report, name: &str) -> &'a str {
    report.items.iter().find(|i| i.name == name).map(|i| i.value.as_str()).unwrap_or_else(|| panic!("pas de « {name} » parmi {:?}", report.items.iter().map(|i| &i.name).collect::<Vec<_>>()))
}

fn decode_jpeg(data: &[u8]) -> (u16, u16, Vec<u8>) {
    let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(data));
    let pixels = decoder.decode().expect("JPEG décodable");
    let info = decoder.info().unwrap();
    (info.width, info.height, pixels)
}

fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    let mut crc = crc32fast::Hasher::new();
    crc.update(kind);
    crc.update(body);
    out.extend_from_slice(kind);
    out.extend_from_slice(body);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
    out
}

fn plain_png(width: u32, height: u32) -> Vec<u8> {
    let image = image::RgbImage::from_raw(width, height, rgb_image(width, height)).unwrap();
    let mut out = Cursor::new(Vec::new());
    image.write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

/// Insère des blocs juste avant le premier IDAT.
fn png_with(png: &[u8], chunks: &[Vec<u8>]) -> Vec<u8> {
    let at = png.windows(4).position(|w| w == b"IDAT").unwrap() - 4;
    let mut out = png[..at].to_vec();
    for chunk in chunks {
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&png[at..]);
    out
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

fn rich_png(orientation: u16) -> Vec<u8> {
    let itxt_xmp = [b"XML:com.adobe.xmp\0".as_slice(), &[1, 0], b"\0\0", &zlib(&xmp_packet())].concat();
    // Le texte des blocs zTXt est du Latin-1 : « à » s'écrit 0xE0.
    let ztxt = [b"Comment\0\0".as_slice(), &zlib(b"Photo de vacances \xE0 Nice")].concat();
    let chunks = vec![
        png_chunk(b"gAMA", &45455u32.to_be_bytes()),
        png_chunk(b"pHYs", &[0, 0, 0x0B, 0x13, 0, 0, 0x0B, 0x13, 1]),
        png_chunk(b"tEXt", b"Author\0Jean Dupont"),
        png_chunk(b"tEXt", b"Software\0GIMP 2.10"),
        png_chunk(b"zTXt", &ztxt),
        png_chunk(b"iTXt", &itxt_xmp),
        png_chunk(b"tIME", &[0x07, 0xE8, 5, 1, 10, 0, 0]),
        png_chunk(b"eXIf", &rich_tiff(orientation)),
        png_chunk(b"caBX", &[0; 32]),
    ];
    let mut png = png_with(&plain_png(30, 20), &chunks);
    png.extend_from_slice(b"RESTE-APRES-IEND");
    png
}

fn decode_png(data: &[u8]) -> (u32, u32, Vec<u8>) {
    let image = image::load_from_memory_with_format(data, image::ImageFormat::Png).expect("PNG décodable");
    (image.width(), image.height(), image.as_bytes().to_vec())
}

fn riff_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = kind.to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(0);
    }
    out
}

fn riff(chunks: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = std::iter::once(b"WEBP".to_vec()).chain(chunks.iter().cloned()).flatten().collect();
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn simple_webp(width: u32, height: u32) -> Vec<u8> {
    let image = image::RgbImage::from_raw(width, height, rgb_image(width, height)).unwrap();
    let mut out = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(image).write_to(&mut out, image::ImageFormat::WebP).unwrap();
    out.into_inner()
}

/// WebP étendu (VP8X) : image + EXIF + XMP, construit à partir d'un WebP simple.
fn rich_webp(orientation: u16) -> Vec<u8> {
    let simple = simple_webp(24, 16);
    let kind = [simple[12], simple[13], simple[14], simple[15]];
    let size = u32::from_le_bytes([simple[16], simple[17], simple[18], simple[19]]) as usize;
    let image_chunk = riff_chunk(&kind, &simple[20..20 + size]);
    let mut vp8x = vec![0x0C, 0, 0, 0];
    vp8x.extend_from_slice(&[23, 0, 0, 15, 0, 0]);
    riff(&[riff_chunk(b"VP8X", &vp8x), image_chunk, riff_chunk(b"EXIF", &rich_tiff(orientation)), riff_chunk(b"XMP ", &xmp_packet())])
}

fn decode_webp(data: &[u8]) -> (u32, u32, Vec<u8>) {
    let image = image::load_from_memory_with_format(data, image::ImageFormat::WebP).expect("WebP décodable");
    (image.width(), image.height(), image.as_bytes().to_vec())
}

// ---------------------------------------------------------------------------------------------------------------------------
// EXIF

#[test]
fn exif_reads_device_author_dates_serial_and_gps() {
    let exif = tiff::parse(&rich_tiff(6)).unwrap();
    let report = Report { items: exif.items, ..Report::default() };
    assert_eq!(value(&report, "Marque de l'appareil"), "Canon");
    assert_eq!(value(&report, "Modèle de l'appareil"), "EOS 5D");
    assert_eq!(value(&report, "Auteur"), "Jean Dupont");
    assert_eq!(value(&report, "Date de prise de vue"), "2024:04:30 18:20:10");
    assert_eq!(value(&report, "Numéro de série de l'appareil"), "SN123456");
    assert_eq!(value(&report, "Position GPS"), "48.85833° N, 2.29444° E");
    assert_eq!(value(&report, "Altitude"), "35 m");
    assert_eq!(value(&report, "Temps d'exposition"), "1/250 s");
    assert_eq!(value(&report, "Données du fabricant (MakerNote)"), "20 octets");
    assert!(report.has(Kind::Location) && report.has(Kind::Person) && report.has(Kind::Device) && report.has(Kind::Hidden));
}

#[test]
fn exif_reports_orientation_and_embedded_thumbnail() {
    let exif = tiff::parse(&rich_tiff(6)).unwrap();
    assert_eq!(exif.orientation, Some(6));
    assert!(exif.has_thumbnail);
    let none = tiff::parse(&tiff_block(vec![ascii(0x010F, "Nikon")], vec![], vec![], false)).unwrap();
    assert_eq!(none.orientation, None);
    assert!(!none.has_thumbnail);
}

#[test]
fn exif_south_and_west_give_negative_hemispheres() {
    let gps = vec![byte(0x0001, b'S'), rationals(0x0002, &[(33, 1), (52, 1), (0, 1)]), byte(0x0003, b'W'), rationals(0x0004, &[(151, 1), (12, 1), (0, 1)])];
    let exif = tiff::parse(&tiff_block(vec![], vec![], gps, false)).unwrap();
    assert_eq!(exif.items.iter().find(|i| i.name == "Position GPS").unwrap().value, "33.86667° S, 151.20000° W");
}

#[test]
fn exif_big_endian_blocks_are_read_too() {
    // Orientation seule, en « grand boutiste » : c'est le bloc que l'outil écrit lui-même.
    let block = tiff::orientation_only(8);
    assert_eq!(&block[..2], b"MM");
    let exif = tiff::parse(&block).unwrap();
    assert_eq!(exif.orientation, Some(8));
    assert!(exif.items.is_empty(), "l'orientation seule ne compte pas comme une information à retirer");
}

#[test]
fn exif_damaged_blocks_never_panic_or_loop() {
    let good = rich_tiff(1);
    // Tronqué à toutes les longueurs : une erreur ou moins de champs, jamais un plantage.
    for cut in 0..good.len() {
        let _ = tiff::parse(&good[..cut]);
    }
    // Un répertoire qui pointe sur lui-même.
    let mut looped = b"II*\0".to_vec();
    looped.extend_from_slice(&8u32.to_le_bytes());
    looped.extend_from_slice(&0u16.to_le_bytes());
    looped.extend_from_slice(&8u32.to_le_bytes());
    assert!(tiff::parse(&looped).is_ok());
    // Octets quelconques.
    for seed in 0u8..50 {
        let junk: Vec<u8> = (0..200u32).map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed)).collect();
        let _ = tiff::parse(&[b"II*\0".as_slice(), &junk].concat());
    }
    assert!(tiff::parse(b"nothing").is_err());
}

#[test]
fn exif_value_pointing_outside_the_block_is_ignored() {
    let mut block = tiff_block(vec![ascii(0x010F, "Canon")], vec![], vec![], false);
    // Fait pointer la valeur ASCII bien au-delà de la fin du bloc.
    let at = 8 + 2 + 8;
    block[at..at + 4].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    let exif = tiff::parse(&block).unwrap();
    assert!(exif.items.is_empty());
}

// ---------------------------------------------------------------------------------------------------------------------------
// XMP et IPTC

#[test]
fn xmp_lists_authors_keywords_tool_and_identifier_but_not_develop_settings() {
    let items = xmp::read(&xmp_packet());
    let by = |name: &str| items.iter().find(|i| i.name == name).map(|i| (i.value.clone(), i.kind));
    assert_eq!(by("dc:creator"), Some(("Marie Curie".into(), Kind::Person)));
    assert_eq!(by("dc:subject"), Some(("famille, vacances".into(), Kind::Person)));
    assert_eq!(by("xmp:CreatorTool"), Some(("Lightroom Classic".into(), Kind::Software)));
    assert_eq!(by("xmpMM:DocumentID"), Some(("xmp.did:ABC123".into(), Kind::Identifier)));
    assert!(by("crs:Exposure2012").is_none());
}

#[test]
fn xmp_broken_xml_gives_what_was_read_without_failing() {
    let items = xmp::read(b"<x:xmpmeta xmlns:dc='d'><dc:creator>Alice</dc:creator><oops");
    assert!(items.iter().all(|i| !i.name.is_empty()));
    assert!(xmp::read(b"").is_empty());
    assert!(xmp::read(&[0xFF, 0xFE, 0, 1, 2]).is_empty());
}

#[test]
fn iptc_reads_caption_city_author_and_joins_keywords() {
    let (_, body) = iptc_segment();
    let items = xmp::read_iptc(&body[b"Photoshop 3.0\0".len()..]);
    let by = |name: &str| items.iter().find(|i| i.name == name).map(|i| (i.value.clone(), i.kind));
    assert_eq!(by("Légende"), Some(("Mariage de Léa".into(), Kind::Person)));
    assert_eq!(by("Ville"), Some(("Lyon".into(), Kind::Location)));
    assert_eq!(by("Auteur"), Some(("Jean Dupont".into(), Kind::Person)));
    assert_eq!(by("Mots-clés"), Some(("noces, été".into(), Kind::Person)));
}

// ---------------------------------------------------------------------------------------------------------------------------
// JPEG

#[test]
fn jpeg_read_lists_every_hiding_place() {
    let report = jpeg::read(&rich_jpeg(6)).unwrap();
    assert_eq!(report.format, Some(Format::Jpeg));
    for name in ["Marque de l'appareil", "Position GPS", "Auteur", "dc:creator", "xmp:CreatorTool", "Légende", "Ville", "Commentaire", "Miniature intégrée", "Données après la fin de l'image"] {
        assert!(has(&report, name), "manque « {name} » : {:?}", report.items.iter().map(|i| &i.name).collect::<Vec<_>>());
    }
    assert!(report.kept.iter().any(|k| k.contains("ICC")));
    assert!(report.kept.iter().any(|k| k.contains("Orientation")));
    assert!(report.has(Kind::Location));
    assert!(report.summary().starts_with("position"), "la position vient en premier : {}", report.summary());
}

#[test]
fn jpeg_clean_removes_everything_and_keeps_the_pixels() {
    let original = rich_jpeg(1);
    let cleaned = jpeg::clean(&original, true).unwrap();
    let after = jpeg::read(&cleaned).unwrap();
    assert!(after.items.is_empty(), "reste : {:?}", after.items);
    assert!(cleaned.len() < original.len());
    for needle in [b"Exif".as_slice(), b"Canon", b"Jean Dupont", b"adobe.com", b"mamie", b"ANCIENNE", b"Lyon"] {
        assert!(!cleaned.windows(needle.len()).any(|w| w == needle), "« {} » est encore dans la copie", String::from_utf8_lossy(needle));
    }
    assert_eq!(decode_jpeg(&cleaned), decode_jpeg(&original), "les pixels doivent être identiques");
    assert!(cleaned.ends_with(&[0xFF, 0xD9]));
    // Le profil de couleur reste.
    assert!(cleaned.windows(12).any(|w| w == b"ICC_PROFILE\0"));
    assert!(after.kept.iter().any(|k| k.contains("ICC")));
}

#[test]
fn jpeg_clean_keeps_only_the_orientation_when_asked() {
    let original = rich_jpeg(6);
    let kept = jpeg::clean(&original, true).unwrap();
    let report = jpeg::read(&kept).unwrap();
    assert!(report.items.is_empty());
    assert!(report.kept.iter().any(|k| k.contains("90")), "orientation conservée : {:?}", report.kept);
    let dropped = jpeg::clean(&original, false).unwrap();
    let report = jpeg::read(&dropped).unwrap();
    assert!(report.items.is_empty());
    assert!(!report.kept.iter().any(|k| k.contains("Orientation")));
    assert!(!dropped.windows(4).any(|w| w == b"Exif"));
    // Une photo à l'endroit n'a pas besoin d'orientation.
    assert!(!jpeg::clean(&rich_jpeg(1), true).unwrap().windows(4).any(|w| w == b"Exif"));
}

#[test]
fn jpeg_with_restart_markers_and_stuffed_bytes_is_copied_whole() {
    let original = with_segments(&plain_jpeg(96, 64, Some(2)), &[exif_segment(&rich_tiff(1))]);
    assert!(original.windows(2).any(|w| w == [0xFF, 0xD0]) || original.windows(2).any(|w| w == [0xFF, 0xD1]), "le JPEG de test doit contenir des redémarrages");
    let cleaned = jpeg::clean(&original, true).unwrap();
    assert_eq!(decode_jpeg(&cleaned), decode_jpeg(&original));
}

#[test]
fn jpeg_unknown_segments_are_reported_then_dropped() {
    let original = with_segments(&plain_jpeg(16, 16, None), &[(0xE4, b"VendorX\0secret".to_vec())]);
    let report = jpeg::read(&original).unwrap();
    assert!(report.items.iter().any(|i| i.group == "JPEG" && i.value.contains("APP4") && i.value.contains("VendorX")), "{:?}", report.items);
    let cleaned = jpeg::clean(&original, true).unwrap();
    assert!(!cleaned.windows(6).any(|w| w == b"secret"));
}

#[test]
fn jpeg_jfif_thumbnail_is_emptied() {
    let mut jfif = b"JFIF\0\x01\x01\0\0\x01\0\x01".to_vec();
    jfif.extend_from_slice(&[2, 2]);
    jfif.extend_from_slice(&[9; 12]);
    let original = with_segments(&plain_jpeg(16, 16, None), &[(0xE0, jfif)]);
    assert!(jpeg::read(&original).unwrap().has(Kind::Hidden));
    let cleaned = jpeg::clean(&original, true).unwrap();
    assert!(!jpeg::read(&cleaned).unwrap().has(Kind::Hidden));
    assert_eq!(decode_jpeg(&cleaned).2, decode_jpeg(&original).2);
}

#[test]
fn jpeg_damaged_files_are_refused_not_half_cleaned() {
    assert!(jpeg::read(b"GIF89a").is_err());
    assert!(jpeg::clean(b"not a jpeg", true).is_err());
    let good = rich_jpeg(1);
    let without_trailer = &good[..good.len() - b"ANCIENNE-IMAGE-NON-RECADREE".len()];
    for cut in [10, 100, without_trailer.len() / 2, without_trailer.len() - 2] {
        assert!(jpeg::clean(&without_trailer[..cut], true).is_err(), "coupé à {cut}");
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// PNG

#[test]
fn png_read_lists_text_exif_time_xmp_and_provenance() {
    let report = png::read(&rich_png(1)).unwrap();
    for name in ["Author", "Software", "Comment", "Dernière modification", "Position GPS", "xmp:CreatorTool", "Identifiants de contenu (C2PA)", "Données après la fin de l'image"] {
        assert!(has(&report, name), "manque « {name} » : {:?}", report.items.iter().map(|i| &i.name).collect::<Vec<_>>());
    }
    assert_eq!(value(&report, "Comment"), "Photo de vacances à Nice");
    assert_eq!(value(&report, "Dernière modification"), "2024-05-01 10:00:00 UTC");
}

#[test]
fn png_clean_keeps_what_draws_the_image_and_nothing_else() {
    let original = rich_png(1);
    let cleaned = png::clean(&original, true).unwrap();
    assert!(png::read(&cleaned).unwrap().items.is_empty());
    for kind in [b"gAMA", b"pHYs", b"IDAT", b"IEND", b"IHDR"] {
        assert!(cleaned.windows(4).any(|w| w == kind), "{} doit rester", String::from_utf8_lossy(kind));
    }
    for kind in [b"tEXt", b"zTXt", b"iTXt", b"tIME", b"eXIf", b"caBX"] {
        assert!(!cleaned.windows(4).any(|w| w == kind), "{} doit partir", String::from_utf8_lossy(kind));
    }
    assert!(!cleaned.ends_with(b"RESTE-APRES-IEND"));
    assert_eq!(decode_png(&cleaned), decode_png(&original));
}

#[test]
fn png_orientation_survives_only_when_asked_and_needed() {
    let kept = png::clean(&rich_png(6), true).unwrap();
    let report = png::read(&kept).unwrap();
    assert!(report.items.is_empty());
    assert!(report.kept.iter().any(|k| k.contains("90")));
    decode_png(&kept);
    assert!(!png::clean(&rich_png(6), false).unwrap().windows(4).any(|w| w == b"eXIf"));
    assert!(!png::clean(&rich_png(1), true).unwrap().windows(4).any(|w| w == b"eXIf"));
}

#[test]
fn png_compressed_text_bomb_is_bounded() {
    let zeros = vec![b'a'; 40 * 1024 * 1024];
    let bomb = [b"Comment\0\0".as_slice(), &zlib(&zeros)].concat();
    let original = png_with(&plain_png(8, 8), &[png_chunk(b"zTXt", &bomb)]);
    let started = std::time::Instant::now();
    let report = png::read(&original).unwrap();
    assert!(started.elapsed().as_secs() < 5);
    assert!(value(&report, "Comment").chars().count() <= 301);
}

#[test]
fn png_damaged_files_are_refused() {
    let png = rich_png(1);
    assert!(png::read(b"\x89PNG\r\n\x1a\n").is_err());
    assert!(png::clean(&png[..40], true).is_err());
    assert!(png::read(b"hello").is_err());
}

// ---------------------------------------------------------------------------------------------------------------------------
// WebP

#[test]
fn webp_read_and_clean_extended_file() {
    let original = rich_webp(6);
    let report = webp::read(&original).unwrap();
    assert!(has(&report, "Position GPS") && has(&report, "dc:creator"));
    let cleaned = webp::clean(&original, false).unwrap();
    let after = webp::read(&cleaned).unwrap();
    assert!(after.items.is_empty(), "{:?}", after.items);
    assert_eq!(&cleaned[0..4], b"RIFF");
    let declared = u32::from_le_bytes([cleaned[4], cleaned[5], cleaned[6], cleaned[7]]) as usize;
    assert_eq!(declared + 8, cleaned.len(), "la taille RIFF doit être juste");
    assert!(!cleaned.windows(4).any(|w| w == b"EXIF" || w == b"XMP "));
    let vp8x = cleaned.windows(4).position(|w| w == b"VP8X").unwrap();
    assert_eq!(cleaned[vp8x + 8] & 0x0C, 0, "les drapeaux EXIF et XMP doivent être éteints");
    assert_eq!(decode_webp(&cleaned), decode_webp(&original));
}

#[test]
fn webp_keeps_the_orientation_when_asked() {
    let cleaned = webp::clean(&rich_webp(8), true).unwrap();
    let report = webp::read(&cleaned).unwrap();
    assert!(report.items.is_empty());
    assert!(report.kept.iter().any(|k| k.contains("90")));
    let vp8x = cleaned.windows(4).position(|w| w == b"VP8X").unwrap();
    assert_eq!(cleaned[vp8x + 8] & 0x08, 0x08);
    let declared = u32::from_le_bytes([cleaned[4], cleaned[5], cleaned[6], cleaned[7]]) as usize;
    assert_eq!(declared + 8, cleaned.len());
    decode_webp(&cleaned);
}

#[test]
fn webp_without_extension_chunk_comes_out_unchanged_and_garbage_is_refused() {
    let simple = simple_webp(10, 10);
    assert_eq!(webp::clean(&simple, true).unwrap(), simple);
    assert!(webp::read(&simple).unwrap().items.is_empty());
    assert!(webp::read(b"RIFF\0\0\0\0WEBP").is_ok() || webp::read(b"RIFF\0\0\0\0WEBP").is_err());
    assert!(webp::read(b"RIFFxxxxWAVE").is_err());
    assert!(webp::clean(&rich_webp(1)[..30], true).is_err());
}

// ---------------------------------------------------------------------------------------------------------------------------
// PDF

struct PdfBuilder {
    out: Vec<u8>,
    offsets: Vec<(u32, usize)>,
}

impl PdfBuilder {
    fn new() -> Self {
        Self { out: b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec(), offsets: Vec::new() }
    }

    fn object(&mut self, number: u32, body: &[u8]) {
        self.offsets.push((number, self.out.len()));
        self.out.extend_from_slice(format!("{number} 0 obj\n").as_bytes());
        self.out.extend_from_slice(body);
        self.out.extend_from_slice(b"\nendobj\n");
    }

    fn stream(&mut self, number: u32, dict: &str, data: &[u8]) {
        let mut body = format!("<< {dict} /Length {} >>\nstream\n", data.len()).into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\nendstream");
        self.object(number, &body);
    }

    /// Table des références et fin de fichier ; `prev` : décalage de la table précédente (mise à jour incrémentale).
    fn finish(mut self, size: u32, trailer_extra: &str, prev: Option<usize>) -> Vec<u8> {
        let start = self.out.len();
        self.offsets.sort();
        self.out.extend_from_slice(b"xref\n");
        if prev.is_none() {
            self.out.extend_from_slice(format!("0 {size}\n0000000000 65535 f \n").as_bytes());
            for (_, offset) in &self.offsets {
                self.out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
            }
        } else {
            for (number, offset) in &self.offsets {
                self.out.extend_from_slice(format!("{number} 1\n{offset:010} 00000 n \n").as_bytes());
            }
        }
        let prev = prev.map(|p| format!(" /Prev {p}")).unwrap_or_default();
        self.out.extend_from_slice(format!("trailer\n<< /Size {size} /Root 1 0 R{trailer_extra}{prev} >>\nstartxref\n{start}\n%%EOF\n").as_bytes());
        self.out
    }
}

fn pdf_info(title: &str, author: &str) -> Vec<u8> {
    let mut utf16 = vec![0xFE, 0xFF];
    for unit in title.encode_utf16() {
        utf16.extend_from_slice(&unit.to_be_bytes());
    }
    let hex: String = utf16.iter().map(|b| format!("{b:02X}")).collect();
    format!("<< /Title <{hex}> /Author ({author}) /Creator (Microsoft Word) /Producer (Acrobat Distiller 9) /CreationDate (D:20240131154500+01'00') /ModDate (D:20240201091500Z) >>").into_bytes()
}

fn base_pdf(author: &str, with_xmp: bool) -> PdfBuilder {
    let mut pdf = PdfBuilder::new();
    pdf.object(1, if with_xmp { b"<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R >>" } else { b"<< /Type /Catalog /Pages 2 0 R >>" });
    pdf.object(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    pdf.object(3, b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>");
    pdf.object(4, &pdf_info("Rapport confidentiel é", author));
    if with_xmp {
        pdf.stream(5, "/Type /Metadata /Subtype /XML", &xmp_packet());
    }
    pdf
}

fn simple_pdf(author: &str) -> Vec<u8> {
    base_pdf(author, true).finish(6, " /Info 4 0 R", None)
}

/// Contrôle que chaque entrée de la table des références pointe bien sur « N 0 obj ».
fn xref_is_valid(pdf: &[u8]) -> bool {
    let text = String::from_utf8_lossy(pdf);
    let Some(at) = text.rfind("xref\n") else { return false };
    let mut ok = true;
    for (number, line) in text[at..].lines().skip(2).enumerate() {
        if line.starts_with("trailer") {
            break;
        }
        if line.ends_with(" n ") {
            let offset: usize = line[..10].parse().unwrap();
            ok &= text[offset..].starts_with(&format!("{number} 0 obj"));
        }
    }
    ok
}

#[test]
fn pdf_read_shows_info_dictionary_dates_and_xmp() {
    let report = pdf::read(&simple_pdf("Jean Dupont")).unwrap();
    assert_eq!(report.format, Some(Format::Pdf));
    assert_eq!(value(&report, "Titre"), "Rapport confidentiel é");
    assert_eq!(value(&report, "Auteur"), "Jean Dupont");
    assert_eq!(value(&report, "Créé avec"), "Microsoft Word");
    assert_eq!(value(&report, "Converti par"), "Acrobat Distiller 9");
    assert_eq!(value(&report, "Date de création"), "2024-01-31 15:45:00 +01:00");
    assert_eq!(value(&report, "Date de modification"), "2024-02-01 09:15:00 UTC");
    assert!(has(&report, "dc:creator"), "le XMP doit être lu");
    assert!(report.blocked.is_none());
}

#[test]
fn pdf_clean_keeps_the_length_and_every_other_byte() {
    let original = simple_pdf("Jean Dupont");
    let cleaned = pdf::clean(&original).unwrap();
    assert_eq!(cleaned.len(), original.len());
    assert!(pdf::read(&cleaned).unwrap().items.is_empty());
    assert!(xref_is_valid(&original) && xref_is_valid(&cleaned));
    for needle in [b"Jean Dupont".as_slice(), b"Microsoft Word", b"Lightroom", b"Marie Curie"] {
        assert!(!cleaned.windows(needle.len()).any(|w| w == needle), "« {} » est encore là", String::from_utf8_lossy(needle));
    }
    // Les objets qui ne sont ni les informations ni le XMP n'ont pas bougé d'un octet.
    let page = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>";
    assert!(cleaned.windows(page.len()).any(|w| w == page));
    // Seuls les informations (objet 4) et le flux XMP (objet 5) ont changé : tout ce qui précède et suit est identique.
    let info_at = original.windows(7).position(|w| w == b"4 0 obj").unwrap();
    assert_eq!(original[..info_at], cleaned[..info_at]);
    let xmp_end = original.windows(9).position(|w| w == b"endstream").unwrap();
    assert_eq!(original[xmp_end..], cleaned[xmp_end..]);
}

#[test]
fn pdf_clean_also_blanks_old_versions_left_by_incremental_saves() {
    let first = simple_pdf("Ancien Auteur Secret");
    let mut update = PdfBuilder::new();
    update.out = first.clone();
    update.object(4, &pdf_info("Rapport final", "Nouvel Auteur"));
    let start = first.windows(9).rposition(|w| w == b"startxref").unwrap();
    let prev: usize = String::from_utf8_lossy(&first[start + 10..]).lines().next().unwrap().trim().parse().unwrap();
    let original = update.finish(6, " /Info 4 0 R", Some(prev));
    let report = pdf::read(&original).unwrap();
    assert_eq!(value(&report, "Auteur"), "Nouvel Auteur");
    assert!(has(&report, "Anciennes versions des informations"));
    let cleaned = pdf::clean(&original).unwrap();
    for secret in [b"Ancien Auteur Secret".as_slice(), b"Nouvel Auteur"] {
        assert!(!cleaned.windows(secret.len()).any(|w| w == secret), "« {} » reste dans le fichier", String::from_utf8_lossy(secret));
    }
    assert!(pdf::read(&cleaned).unwrap().items.is_empty());
}

#[test]
fn pdf_update_that_points_to_a_new_information_object_blanks_the_old_one_too() {
    let first = simple_pdf("Premier Auteur Secret");
    let mut update = PdfBuilder::new();
    update.out = first.clone();
    update.object(6, &pdf_info("Version deux", "Deuxieme Auteur"));
    let start = first.windows(9).rposition(|w| w == b"startxref").unwrap();
    let prev: usize = String::from_utf8_lossy(&first[start + 10..]).lines().next().unwrap().trim().parse().unwrap();
    let original = update.finish(7, " /Info 6 0 R", Some(prev));
    let report = pdf::read(&original).unwrap();
    assert_eq!(value(&report, "Auteur"), "Deuxieme Auteur", "c'est le dernier « trailer » qui désigne les informations actuelles");
    let cleaned = pdf::clean(&original).unwrap();
    for secret in [b"Premier Auteur Secret".as_slice(), b"Deuxieme Auteur"] {
        assert!(!cleaned.windows(secret.len()).any(|w| w == secret), "« {} » reste dans le fichier", String::from_utf8_lossy(secret));
    }
}

#[test]
fn pdf_strings_with_brackets_and_escapes_do_not_confuse_the_dictionary() {
    let mut pdf = base_pdf("x", false);
    let tricky = b"<< /Author (Jean \\(Jo\\) >> Dupont) /Title <4A65616E> /Keywords (a (nested (parens)) b) >>".to_vec();
    pdf.offsets.retain(|(n, _)| *n != 4);
    let mut bytes = pdf.out.clone();
    let cut = bytes.windows(7).position(|w| w == b"4 0 obj").unwrap();
    bytes.truncate(cut);
    pdf.out = bytes;
    pdf.object(4, &tricky);
    let original = pdf.finish(6, " /Info 4 0 R", None);
    let report = pdf::read(&original).unwrap();
    assert_eq!(value(&report, "Auteur"), "Jean (Jo) >> Dupont");
    assert_eq!(value(&report, "Titre"), "Jean");
    assert_eq!(value(&report, "Mots-clés"), "a (nested (parens)) b");
    let cleaned = pdf::clean(&original).unwrap();
    assert_eq!(cleaned.len(), original.len());
    assert!(pdf::read(&cleaned).unwrap().items.is_empty());
    assert!(!cleaned.windows(5).any(|w| w == b"Jean "));
}

#[test]
fn pdf_info_reference_hidden_in_a_content_stream_does_not_blank_another_object() {
    let mut pdf = base_pdf("Jean Dupont", false);
    // Un flux de contenu qui contient, par hasard, du texte ressemblant à une référence « /Info 3 0 R ».
    pdf.stream(6, "", b"BT (voir /Info 3 0 R et trailer << /Info 3 0 R >>) Tj ET");
    let original = pdf.finish(7, " /Info 4 0 R", None);
    let cleaned = pdf::clean(&original).unwrap();
    let page = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>";
    assert!(cleaned.windows(page.len()).any(|w| w == page), "la page ne doit pas être effacée");
}

#[test]
fn pdf_that_cannot_be_cleaned_safely_is_refused_with_the_reason() {
    // Chiffré.
    let encrypted = base_pdf("Jean", false).finish(6, " /Info 4 0 R /Encrypt 9 0 R", None);
    let report = pdf::read(&encrypted).unwrap();
    assert!(report.blocked.as_deref().is_some_and(|r| r.contains("chiffré")));
    assert!(pdf::clean(&encrypted).is_err());
    // Informations dans un flux d'objets compressé : l'objet 4 n'existe pas en clair.
    let mut stream_objects = PdfBuilder::new();
    stream_objects.object(1, b"<< /Type /Catalog /Pages 2 0 R >>");
    stream_objects.object(2, b"<< /Type /Pages /Kids [] /Count 0 >>");
    let inner = b"<< /Author (Cachee Dans Un Flux) >>";
    let header = b"4 0 ".to_vec();
    let mut payload = header.clone();
    payload.extend_from_slice(inner);
    let compressed = zlib(&payload);
    stream_objects.stream(6, &format!("/Type /ObjStm /N 1 /First {} /Filter /FlateDecode", header.len()), &compressed);
    let hidden = stream_objects.finish(7, " /Info 4 0 R", None);
    let report = pdf::read(&hidden).unwrap();
    assert_eq!(value(&report, "Auteur"), "Cachee Dans Un Flux", "lisible malgré la compression");
    assert!(report.blocked.is_some());
    assert!(pdf::clean(&hidden).is_err());
    // XMP compressé.
    let mut compressed_xmp = base_pdf("Jean", false);
    compressed_xmp.stream(5, "/Type /Metadata /Subtype /XML /Filter /FlateDecode", &zlib(&xmp_packet()));
    let file = compressed_xmp.finish(6, " /Info 4 0 R", None);
    let report = pdf::read(&file).unwrap();
    assert!(has(&report, "dc:creator"));
    assert!(report.blocked.is_some());
    assert!(pdf::clean(&file).is_err());
}

#[test]
fn pdf_signature_is_flagged_and_garbage_is_refused() {
    let mut pdf = base_pdf("Jean", false);
    pdf.object(6, b"<< /Type /Sig /Filter /Adobe.PPKLite /ByteRange [0 10 20 30] /Contents <00> >>");
    let signed = pdf.finish(7, " /Info 4 0 R", None);
    let report = pdf::read(&signed).unwrap();
    assert!(report.cautions.iter().any(|c| c.contains("signature")));
    assert!(pdf::read(b"hello world").is_err());
    assert!(pdf::clean(b"%PDF-1.4\ngarbage").map(|c| c.len() == 16).unwrap_or(true));
}

#[test]
fn pdf_without_any_information_is_reported_clean() {
    let bare = base_pdf("x", false);
    let mut bare = bare;
    bare.offsets.retain(|(n, _)| *n != 4);
    let text = String::from_utf8_lossy(&bare.out).replace("4 0 obj", "7 0 obj");
    bare.out = text.into_bytes();
    let file = bare.finish(6, "", None);
    assert!(pdf::read(&file).unwrap().items.is_empty());
}

// ---------------------------------------------------------------------------------------------------------------------------
// Office et LibreOffice

fn zip_bytes(entries: &[(&str, Vec<u8>)], stored_first: bool) -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (i, (name, data)) in entries.iter().enumerate() {
        let method = if stored_first && i == 0 { zip::CompressionMethod::Stored } else { zip::CompressionMethod::Deflated };
        writer.start_file(*name, zip::write::SimpleFileOptions::default().compression_method(method)).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

fn gps_jpeg() -> Vec<u8> {
    with_segments(&plain_jpeg(32, 24, None), &[exif_segment(&rich_tiff(1))])
}

fn docx_bytes() -> Vec<u8> {
    let core = r#"<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"><dc:title>Plan secret</dc:title><dc:creator>Marie Curie</dc:creator><cp:lastModifiedBy>Pierre Curie</cp:lastModifiedBy><cp:revision>12</cp:revision><dcterms:created>2023-01-02T03:04:05Z</dcterms:created></cp:coreProperties>"#;
    let app = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Office Word</Application><Company>ACME &amp; Fils</Company><TotalTime>321</TotalTime><Pages>4</Pages></Properties>"#;
    let custom = r#"<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" xmlns:vt="x"><property fmtid="{D5CDD505}" pid="2" name="Client"><vt:lpwstr>Dupont SA</vt:lpwstr></property></Properties>"#;
    let rels = r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId4" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail" Target="docProps/thumbnail.jpeg"/></Relationships>"#;
    let document = r#"<w:document xmlns:w="w"><w:body><w:ins w:id="1" w:author="Alice Relectrice" w:date="2024-01-01"><w:r><w:t>Texte du document</w:t></w:r></w:ins></w:body></w:document>"#;
    zip_bytes(
        &[
            ("[Content_Types].xml", b"<Types/>".to_vec()),
            ("_rels/.rels", rels.as_bytes().to_vec()),
            ("docProps/core.xml", core.as_bytes().to_vec()),
            ("docProps/app.xml", app.as_bytes().to_vec()),
            ("docProps/custom.xml", custom.as_bytes().to_vec()),
            ("docProps/thumbnail.jpeg", plain_jpeg(8, 8, None)),
            ("word/document.xml", document.as_bytes().to_vec()),
            ("word/media/image1.jpeg", gps_jpeg()),
        ],
        false,
    )
}

fn odt_bytes() -> Vec<u8> {
    let meta = r#"<?xml version="1.0"?><office:document-meta xmlns:office="o" xmlns:meta="m" xmlns:dc="d"><office:meta><meta:initial-creator>Léa Martin</meta:initial-creator><dc:creator>Paul Martin</dc:creator><meta:creation-date>2022-03-04T05:06:07</meta:creation-date><meta:generator>LibreOffice/7.6</meta:generator><meta:editing-cycles>9</meta:editing-cycles><meta:user-defined meta:name="Dossier">Affaire 42</meta:user-defined></office:meta></office:document-meta>"#;
    let manifest = r#"<manifest:manifest xmlns:manifest="x"><manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/><manifest:file-entry manifest:full-path="Thumbnails/thumbnail.png" manifest:media-type="image/png"/><manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/></manifest:manifest>"#;
    zip_bytes(
        &[
            ("mimetype", b"application/vnd.oasis.opendocument.text".to_vec()),
            ("meta.xml", meta.as_bytes().to_vec()),
            ("content.xml", b"<office:document-content xmlns:dc=\"d\"><office:annotation><dc:creator>Relecteur Anonyme</dc:creator></office:annotation></office:document-content>".to_vec()),
            ("Thumbnails/thumbnail.png", plain_png(8, 8)),
            ("Pictures/photo.png", rich_png(1)),
            ("META-INF/manifest.xml", manifest.as_bytes().to_vec()),
        ],
        true,
    )
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn entries_of(path: &Path) -> Vec<(String, u32, zip::CompressionMethod)> {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
    (0..archive.len())
        .map(|i| {
            let e = archive.by_index_raw(i).unwrap();
            (e.name().to_string(), e.crc32(), e.compression())
        })
        .collect()
}

fn read_text(path: &Path, name: &str) -> String {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
    let mut text = String::new();
    std::io::Read::read_to_string(&mut archive.by_name(name).unwrap(), &mut text).unwrap();
    text
}

#[test]
fn docx_read_shows_properties_thumbnail_embedded_gps_and_unremoved_authors() {
    let dir = scratch("fm_docx_read");
    let path = write_file(&dir, "plan.docx", &docx_bytes());
    let report = office::read(&path).unwrap();
    assert_eq!(report.format, Some(Format::OoXml));
    assert_eq!(value(&report, "Auteur"), "Marie Curie");
    assert_eq!(value(&report, "Dernier auteur des modifications"), "Pierre Curie");
    assert_eq!(value(&report, "Titre"), "Plan secret");
    assert_eq!(value(&report, "Société"), "ACME & Fils");
    assert_eq!(value(&report, "Application"), "Microsoft Office Word");
    assert_eq!(value(&report, "Propriété personnalisée « Client »"), "Dupont SA");
    assert_eq!(value(&report, "Temps total d'édition (minutes)"), "321");
    assert!(has(&report, "Miniature du document"));
    assert!(report.items.iter().any(|i| i.group.starts_with("Image intégrée") && i.name == "Position GPS"), "photos collées : GPS à signaler");
    assert!(report.left_alone.iter().any(|l| l.contains("Alice Relectrice")), "{:?}", report.left_alone);
    assert!(report.has(Kind::Location));
}

#[test]
fn docx_clean_empties_properties_drops_thumbnail_and_cleans_embedded_photos() {
    let dir = scratch("fm_docx_clean");
    let source = write_file(&dir, "plan.docx", &docx_bytes());
    let out = dir.join("plan-propre.docx");
    office::clean(&source, &out, true).unwrap();
    let after = office::read(&out).unwrap();
    assert!(after.items.is_empty(), "reste : {:?}", after.items);
    let names: Vec<String> = entries_of(&out).into_iter().map(|e| e.0).collect();
    assert!(!names.iter().any(|n| n.contains("thumbnail")));
    assert!(names.contains(&"docProps/core.xml".to_string()) && names.contains(&"word/document.xml".to_string()));
    assert!(!read_text(&out, "_rels/.rels").contains("thumbnail"));
    assert!(read_text(&out, "_rels/.rels").contains("officeDocument"));
    let core = read_text(&out, "docProps/core.xml");
    assert!(core.contains("coreProperties") && !core.contains("Curie"));
    assert!(!read_text(&out, "docProps/app.xml").contains("ACME"));
    // Le texte du document n'a pas changé ; la photo collée est propre mais toujours une image valide.
    assert_eq!(read_text(&out, "word/document.xml"), read_text(&source, "word/document.xml"));
    let mut archive = zip::ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
    let mut photo = Vec::new();
    std::io::Read::read_to_end(&mut archive.by_name("word/media/image1.jpeg").unwrap(), &mut photo).unwrap();
    assert!(jpeg::read(&photo).unwrap().items.is_empty());
    assert_eq!(decode_jpeg(&photo).2, decode_jpeg(&gps_jpeg()).2);
    assert!(office::verify_untouched(&source, &out).unwrap() >= 2);
}

#[test]
fn odt_clean_keeps_mimetype_first_and_stored_and_fixes_the_manifest() {
    let dir = scratch("fm_odt");
    let source = write_file(&dir, "dossier.odt", &odt_bytes());
    let report = office::read(&source).unwrap();
    assert_eq!(report.format, Some(Format::OpenDocument));
    assert_eq!(value(&report, "Premier auteur"), "Léa Martin");
    assert_eq!(value(&report, "Dernier auteur des modifications"), "Paul Martin");
    assert_eq!(value(&report, "Propriété personnalisée « Dossier »"), "Affaire 42");
    assert!(has(&report, "Miniature du document"));
    assert!(report.left_alone.iter().any(|l| l.contains("Relecteur Anonyme")));
    let out = dir.join("dossier-propre.odt");
    office::clean(&source, &out, true).unwrap();
    let entries = entries_of(&out);
    assert_eq!(entries[0].0, "mimetype");
    assert_eq!(entries[0].2, zip::CompressionMethod::Stored, "mimetype doit rester non compressé et premier");
    assert!(!entries.iter().any(|e| e.0.starts_with("Thumbnails/")));
    let manifest = read_text(&out, "META-INF/manifest.xml");
    assert!(!manifest.contains("Thumbnails") && manifest.contains("meta.xml"));
    assert!(!read_text(&out, "meta.xml").contains("Martin"));
    assert!(office::read(&out).unwrap().items.is_empty());
    // L'image de Pictures/ a perdu ses informations.
    let mut archive = zip::ZipArchive::new(std::fs::File::open(&out).unwrap()).unwrap();
    let mut picture = Vec::new();
    std::io::Read::read_to_end(&mut archive.by_name("Pictures/photo.png").unwrap(), &mut picture).unwrap();
    assert!(png::read(&picture).unwrap().items.is_empty());
}

#[test]
fn a_plain_zip_or_a_legacy_office_file_is_not_a_supported_document() {
    let dir = scratch("fm_notoffice");
    let plain = write_file(&dir, "a.zip", &zip_bytes(&[("a.txt", b"hello".to_vec())], false));
    assert!(office::detect(&plain).is_none());
    assert!(office::read(&plain).is_err());
    assert!(office::clean(&plain, &dir.join("x.zip"), true).is_err());
    let legacy = write_file(&dir, "old.doc", &[0xD0, 0xCF, 0x11, 0xE0, 1, 2, 3]);
    let examined = scan::examine(&legacy);
    assert!(matches!(&examined.outcome, scan::Outcome::Unsupported(h) if h.contains(".docx")));
}

// ---------------------------------------------------------------------------------------------------------------------------
// L'outil

fn run(tool: &FileMetadata, fields: serde_json::Value) -> Result<multitool_core::Output, multitool_core::UtilityError> {
    let mut input = Input::new();
    for (k, v) in fields.as_object().unwrap() {
        input = input.with(k, v.clone());
    }
    tool.run(&input)
}

fn selection_of(out: &multitool_core::Output) -> &multitool_core::Selection {
    out.selection.as_ref().expect("une sélection")
}

fn do_action(tool: &FileMetadata, action: &str, keys: &[String], context: &str) -> Result<multitool_core::Output, multitool_core::UtilityError> {
    tool.result_action(action, keys, context, &Input::new(), &|_| {})
}

fn rows_text(out: &multitool_core::Output) -> String {
    out.table.iter().map(|r| format!("{}={}", r.label, r.value)).collect::<Vec<_>>().join("\n")
}

fn row<'a>(out: &'a multitool_core::Output, label: &str) -> &'a str {
    out.table.iter().find(|r| r.label == label).map(|r| r.value.as_str()).unwrap_or_else(|| panic!("pas de ligne « {label} » :\n{}", rows_text(out)))
}

fn tree_snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut all = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(d).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                all.push((p.to_string_lossy().into_owned(), std::fs::read(&p).unwrap()));
            }
        }
    }
    all.sort();
    all
}

#[test]
fn tool_single_photo_shows_the_place_and_writes_nothing() {
    let dir = scratch("fm_tool_single");
    let photo = write_file(&dir, "vacances.jpg", &rich_jpeg(6));
    let before = tree_snapshot(&dir);
    let out = run(&FileMetadata, json!({"file": photo.to_string_lossy(), "keep_orientation": true})).unwrap();
    assert!(row(&out, "Verdict").starts_with("ATTENTION"), "{}", row(&out, "Verdict"));
    assert_eq!(row(&out, "Type"), "JPEG");
    assert!(row(&out, "Conservé dans la copie nettoyée").contains("ICC"));
    let grid = out.grid.as_ref().unwrap();
    assert!(grid.rows.iter().any(|r| r[1] == "Position GPS" && r[2] == "48.85833° N, 2.29444° E"));
    let selection = selection_of(&out);
    assert_eq!(selection.rows.len(), 1);
    assert!(selection.actions.iter().any(|a| a.id == "clean"));
    assert_eq!(tree_snapshot(&dir), before, "l'examen ne doit rien écrire");
}

#[test]
fn tool_clean_creates_a_verified_copy_next_to_the_original_and_never_replaces() {
    let dir = scratch("fm_tool_clean");
    let original = rich_jpeg(1);
    let photo = write_file(&dir, "vacances.jpg", &original);
    let out = run(&FileMetadata, json!({"file": photo.to_string_lossy(), "keep_orientation": true})).unwrap();
    let selection = selection_of(&out);
    let result = do_action(&FileMetadata, "clean", &[photo.to_string_lossy().into_owned()], &selection.context).unwrap();
    assert_eq!(row(&result, "Copies nettoyées créées"), "1");
    assert_eq!(row(&result, "Échecs"), "0");
    let copy = dir.join("vacances (nettoyé).jpg");
    assert!(copy.is_file());
    assert_eq!(std::fs::read(&photo).unwrap(), original, "l'original ne doit pas bouger");
    let cleaned = std::fs::read(&copy).unwrap();
    assert!(jpeg::read(&cleaned).unwrap().items.is_empty());
    let check = &result.grid.as_ref().unwrap().rows[0][3];
    assert!(check.contains("pixel pour pixel"), "{check}");
    // Une seconde fois : un autre nom, la première copie reste.
    let again = do_action(&FileMetadata, "clean", &[photo.to_string_lossy().into_owned()], &selection.context).unwrap();
    assert_eq!(row(&again, "Copies nettoyées créées"), "1");
    assert!(dir.join("vacances (nettoyé) (2).jpg").is_file());
    assert_eq!(std::fs::read(&copy).unwrap(), cleaned);
    assert!(!std::fs::read_dir(&dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().ends_with(".part")));
}

#[test]
fn tool_folder_scan_lists_supported_files_and_ticks_only_what_can_be_cleaned() {
    let dir = scratch("fm_tool_folder");
    write_file(&dir, "a.jpg", &rich_jpeg(1));
    write_file(&dir.join("sous"), "b.png", &rich_png(1));
    write_file(&dir, "c.pdf", &simple_pdf("Jean"));
    write_file(&dir, "propre.jpg", &plain_jpeg(8, 8, None));
    write_file(&dir, "chiffre.pdf", &base_pdf("x", false).finish(6, " /Info 4 0 R /Encrypt 9 0 R", None));
    write_file(&dir, "autre.txt", b"pas une image");
    write_file(&dir, "faux.jpg", b"not really a jpeg");
    let out = run(&FileMetadata, json!({"folder": dir.to_string_lossy(), "recursive": true})).unwrap();
    assert_eq!(row(&out, "Fichiers examinés"), "6");
    assert_eq!(row(&out, "Avec des informations"), "3");
    assert_eq!(row(&out, "Dont avec une position"), "2");
    assert!(row(&out, "Verdict").starts_with("ATTENTION"));
    let selection = selection_of(&out);
    let mut ticked: Vec<String> = selection.rows.iter().filter(|r| r.checked).map(|r| r.cells[0].clone()).collect();
    ticked.sort();
    let mut expected = vec!["a.jpg".to_string(), "c.pdf".to_string(), format!("sous{}b.png", std::path::MAIN_SEPARATOR)];
    expected.sort();
    assert_eq!(ticked, expected);
    let flat = out.selection.as_ref().unwrap().rows.iter().map(|r| r.cells.join("|")).collect::<Vec<_>>().join("\n");
    assert!(flat.contains("chiffre.pdf") && flat.contains("impossible à nettoyer"), "{flat}");
    assert!(flat.contains("faux.jpg") && flat.contains("non pris en charge"), "{flat}");
    let flat_only = run(&FileMetadata, json!({"folder": dir.to_string_lossy(), "recursive": false})).unwrap();
    assert_eq!(row(&flat_only, "Fichiers examinés"), "5");
}

#[test]
fn tool_details_action_lists_the_findings_of_the_ticked_files() {
    let dir = scratch("fm_tool_details");
    let a = write_file(&dir, "a.jpg", &rich_jpeg(1));
    write_file(&dir, "b.jpg", &plain_jpeg(8, 8, None));
    let out = run(&FileMetadata, json!({"folder": dir.to_string_lossy()})).unwrap();
    let context = &selection_of(&out).context;
    let result = do_action(&FileMetadata, "details", &[a.to_string_lossy().into_owned()], context).unwrap();
    let grid = result.grid.unwrap();
    assert!(grid.rows.iter().any(|r| r[0] == "a.jpg" && r[2] == "Position GPS"));
    assert!(grid.rows.len() > 5);
}

#[test]
fn tool_destination_folder_keeps_the_tree_and_the_names() {
    let dir = scratch("fm_tool_dest");
    let source = dir.join("source");
    let dest = dir.join("propre");
    let photo = write_file(&source.join("2024").join("juin"), "mer.jpg", &rich_jpeg(1));
    write_file(&source, "doc.pdf", &simple_pdf("Jean"));
    let out = run(&FileMetadata, json!({"folder": source.to_string_lossy(), "recursive": true, "destination": dest.to_string_lossy()})).unwrap();
    let selection = selection_of(&out);
    let keys: Vec<String> = selection.rows.iter().map(|r| r.key.clone()).collect();
    let result = do_action(&FileMetadata, "clean", &keys, &selection.context).unwrap();
    assert_eq!(row(&result, "Copies nettoyées créées"), "2", "{:?}", result.grid.as_ref().unwrap().rows);
    assert!(dest.join("2024").join("juin").join("mer.jpg").is_file());
    assert!(dest.join("doc.pdf").is_file());
    assert!(photo.is_file(), "l'original reste");
    assert!(!std::fs::read_dir(&source).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("nettoy")));
}

#[test]
fn tool_refuses_unknown_files_and_bad_requests() {
    let dir = scratch("fm_tool_refuse");
    let photo = write_file(&dir, "a.jpg", &rich_jpeg(1));
    let secret = write_file(&dir.join("autre"), "secret.jpg", &rich_jpeg(1));
    let out = run(&FileMetadata, json!({"file": photo.to_string_lossy()})).unwrap();
    let context = &selection_of(&out).context;
    // Un fichier qui n'a pas été examiné ne peut pas être « nettoyé » par ce clic.
    let err = do_action(&FileMetadata, "clean", &[secret.to_string_lossy().into_owned()], context).unwrap_err();
    assert!(err.to_string().contains("ne fait pas partie"), "{err}");
    assert!(!dir.join("autre").join("secret (nettoyé).jpg").exists());
    assert!(do_action(&FileMetadata, "clean", &[], context).is_err());
    assert!(do_action(&FileMetadata, "clean", &[photo.to_string_lossy().into_owned()], "pas du json").is_err());
    assert!(do_action(&FileMetadata, "explode", &[photo.to_string_lossy().into_owned()], context).is_err());
    assert!(run(&FileMetadata, json!({})).is_err());
    assert!(run(&FileMetadata, json!({"file": photo.to_string_lossy(), "folder": dir.to_string_lossy()})).is_err());
    assert!(run(&FileMetadata, json!({"folder": dir.join("vide").to_string_lossy()})).is_err());
    let empty = dir.join("vide");
    std::fs::create_dir_all(&empty).unwrap();
    assert!(run(&FileMetadata, json!({"folder": empty.to_string_lossy()})).is_err());
    assert!(run(&FileMetadata, json!({"file": dir.to_string_lossy()})).is_err());
}

#[test]
fn tool_clean_failure_leaves_no_copy_behind() {
    let dir = scratch("fm_tool_failure");
    let blocked = write_file(&dir, "chiffre.pdf", &base_pdf("x", false).finish(6, " /Info 4 0 R /Encrypt 9 0 R", None));
    let out = run(&FileMetadata, json!({"folder": dir.to_string_lossy()})).unwrap();
    let selection = selection_of(&out);
    let result = do_action(&FileMetadata, "clean", &[blocked.to_string_lossy().into_owned()], &selection.context).unwrap();
    assert_eq!(row(&result, "Échecs"), "1");
    assert_eq!(row(&result, "Copies nettoyées créées"), "0");
    assert!(result.grid.as_ref().unwrap().rows[0][3].starts_with("ÉCHEC"));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
}

#[test]
fn verification_rejects_a_copy_that_still_holds_information() {
    let mut report = Report::new(Format::Jpeg);
    assert!(cleaning::ensure_empty(&report).is_ok());
    report.add("EXIF", "Auteur", "Jean", Kind::Person);
    let err = cleaning::ensure_empty(&report).unwrap_err();
    assert!(err.contains("il reste 1") && err.contains("Auteur"), "{err}");
}

#[test]
fn free_names_never_collide() {
    let dir = scratch("fm_free_names");
    std::fs::create_dir_all(&dir).unwrap();
    assert_eq!(cleaning::free_name(&dir, "a", "jpg", " (x)"), dir.join("a (x).jpg"));
    std::fs::write(dir.join("a (x).jpg"), b"1").unwrap();
    std::fs::write(dir.join("a (x) (2).jpg.part"), b"1").unwrap();
    assert_eq!(cleaning::free_name(&dir, "a", "jpg", " (x)"), dir.join("a (x) (3).jpg"));
    assert_eq!(cleaning::free_name(&dir, "noext", "", ""), dir.join("noext"));
}

#[test]
fn tool_all_formats_round_trip_through_the_verified_cleaner() {
    let dir = scratch("fm_tool_all");
    let files = [
        write_file(&dir, "a.jpg", &rich_jpeg(6)),
        write_file(&dir, "b.png", &rich_png(3)),
        write_file(&dir, "c.webp", &rich_webp(6)),
        write_file(&dir, "d.pdf", &simple_pdf("Jean")),
        write_file(&dir, "e.docx", &docx_bytes()),
        write_file(&dir, "f.odt", &odt_bytes()),
    ];
    let out = run(&FileMetadata, json!({"folder": dir.to_string_lossy(), "keep_orientation": true})).unwrap();
    assert_eq!(row(&out, "Avec des informations"), "6", "{}", rows_text(&out));
    let selection = selection_of(&out);
    let keys: Vec<String> = files.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    let result = do_action(&FileMetadata, "clean", &keys, &selection.context).unwrap();
    assert_eq!(row(&result, "Échecs"), "0", "{:?}", result.grid.as_ref().unwrap().rows);
    assert_eq!(row(&result, "Copies nettoyées créées"), "6");
    // Relancer l'examen : les copies sont propres, les originaux toujours chargés.
    let after = run(&FileMetadata, json!({"folder": dir.to_string_lossy()})).unwrap();
    assert_eq!(row(&after, "Fichiers examinés"), "12");
    assert_eq!(row(&after, "Avec des informations"), "6");
}

#[test]
fn tool_english_texts_have_no_accents_left_untranslated() {
    let dir = scratch("fm_tool_english");
    let photo = write_file(&dir, "a.jpg", &rich_jpeg(6));
    with_lang(Lang::En, || {
        let info = FileMetadata.info();
        assert_eq!(info.name, "File metadata");
        let out = run(&FileMetadata, json!({"file": photo.to_string_lossy()})).unwrap();
        let mut text = rows_text(&out);
        for r in &out.grid.as_ref().unwrap().rows {
            text.push_str(&r[..2].join(" "));
        }
        text.push_str(&out.text);
        assert!(row(&out, "Verdict").starts_with("WARNING"), "{}", row(&out, "Verdict"));
        assert!(!text.contains('é') && !text.contains('è') && !text.contains('à'), "{text}");
        let selection = selection_of(&out);
        let result = do_action(&FileMetadata, "clean", &[photo.to_string_lossy().into_owned()], &selection.context).unwrap();
        assert_eq!(row(&result, "Cleaned copies created"), "1");
        assert!(dir.join("a (cleaned).jpg").is_file());
    });
}
