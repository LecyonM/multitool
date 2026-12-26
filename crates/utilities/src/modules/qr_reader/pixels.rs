//! Lecture d'une image en niveaux de gris et recherche des QR codes qu'elle contient.
//!
//! Plusieurs essais se suivent jusqu'au premier qui réussit : image telle quelle, couleurs inversées (code clair sur fond
//! sombre), image réduite (grande photo où le code est net mais énorme) puis image agrandie (code minuscule).

use std::fs::File;
use std::io::{BufReader, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Taille maximale du fichier lu.
const MAX_FILE: u64 = 100 * 1024 * 1024;
/// Nombre maximal de pixels décodés (une photo de 50 millions de pixels passe, mémoire comprise).
const MAX_PIXELS: u64 = 64_000_000;
/// Côté minimal d'une image : un QR code de version 1 compte 21 modules.
const MIN_SIDE: usize = 21;

/// Image en niveaux de gris (0 = noir, 255 = blanc).
pub struct Gray {
    pub w: usize,
    pub h: usize,
    pub pixels: Vec<u8>,
}

/// Un QR code lu : contenu brut, taille, correction d'erreurs et emplacement.
pub struct Found {
    pub bytes: Vec<u8>,
    pub version: usize,
    /// Niveau de correction d'erreurs : `L`, `M`, `Q` ou `H`.
    pub level: char,
    /// Coins (haut-gauche, haut-droit, bas-droit, bas-gauche) en pixels de l'image d'origine.
    pub corners: [(i32, i32); 4],
}

/// Résultat de la recherche : codes lus et nombre de codes repérés mais illisibles.
pub struct Scan {
    pub found: Vec<Found>,
    pub unreadable: usize,
}

/// Charge l'image du chemin donné ; l'erreur explique pourquoi elle est refusée.
pub fn load(path: &Path) -> Result<Gray, String> {
    let meta = std::fs::metadata(path).map_err(|_| tr("Fichier introuvable : vérifiez le chemin.", "File not found: check the path.").to_string())?;
    if !meta.is_file() {
        return Err(tr("Ce chemin est un dossier : choisissez une image.", "This path is a folder: choose an image.").into());
    }
    if meta.len() > MAX_FILE {
        return Err(tr("Fichier trop volumineux (plus de 100 Mo).", "File too large (over 100 MB).").into());
    }
    let mut magic = [0u8; 3];
    let read = File::open(path).and_then(|mut f| f.read(&mut magic)).map_err(|e| tf!("Fichier illisible : {e}", "Unreadable file: {e}"))?;
    let gray = if read == 3 && magic == [0xFF, 0xD8, 0xFF] { load_jpeg(path)? } else { load_other(path)? };
    if gray.w < MIN_SIDE || gray.h < MIN_SIDE {
        return Err(tr("Image trop petite pour contenir un QR code.", "Image too small to hold a QR code.").into());
    }
    Ok(gray)
}

fn load_jpeg(path: &Path) -> Result<Gray, String> {
    let invalid = |e: jpeg_decoder::Error| tf!("JPEG invalide ({e})", "invalid JPEG ({e})");
    let file = File::open(path).map_err(|e| tf!("Fichier illisible : {e}", "Unreadable file: {e}"))?;
    let mut decoder = jpeg_decoder::Decoder::new(BufReader::new(file));
    decoder.read_info().map_err(invalid)?;
    let info = decoder.info().ok_or(tr("JPEG invalide", "invalid JPEG"))?;
    if u64::from(info.width) * u64::from(info.height) > MAX_PIXELS {
        return Err(too_large());
    }
    let raw = decoder.decode().map_err(invalid)?;
    let info = decoder.info().ok_or(tr("JPEG invalide", "invalid JPEG"))?;
    let (w, h) = (usize::from(info.width), usize::from(info.height));
    let pixels: Vec<u8> = match info.pixel_format {
        jpeg_decoder::PixelFormat::L8 => raw,
        jpeg_decoder::PixelFormat::L16 => raw.chunks_exact(2).map(|c| c[0]).collect(),
        jpeg_decoder::PixelFormat::RGB24 => raw.chunks_exact(3).map(|c| luma(c[0], c[1], c[2])).collect(),
        jpeg_decoder::PixelFormat::CMYK32 => return Err(tr("JPEG en couleurs CMJN non pris en charge.", "CMYK JPEG not supported.").into()),
    };
    if pixels.len() != w * h {
        return Err(tr("JPEG invalide (taille de l'image décodée inattendue).", "Invalid JPEG (unexpected size of the decoded image).").into());
    }
    Ok(Gray { w, h, pixels })
}

/// PNG, GIF (première image), BMP, WebP. Les zones transparentes comptent pour du blanc : un code noir sur fond transparent reste lisible.
fn load_other(path: &Path) -> Result<Gray, String> {
    let file = File::open(path).map_err(|e| tf!("Fichier illisible : {e}", "Unreadable file: {e}"))?;
    // Le format se devine au contenu : une extension trompeuse ne compte pas.
    let mut reader = image::ImageReader::new(BufReader::new(file)).with_guessed_format().map_err(|e| tf!("Fichier illisible : {e}", "Unreadable file: {e}"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(40_000);
    limits.max_image_height = Some(40_000);
    limits.max_alloc = Some(1024 * 1024 * 1024);
    reader.limits(limits);
    if reader.format().is_none() {
        return Err(tr("Ce fichier n'est pas une image reconnue (formats lus : PNG, JPEG, GIF, BMP, WebP).", "This file is not a recognised image (formats read: PNG, JPEG, GIF, BMP, WebP).").into());
    }
    let decoded = reader.decode().map_err(|e| tf!("Image invalide ({e})", "Invalid image ({e})"))?;
    if u64::from(decoded.width()) * u64::from(decoded.height()) > MAX_PIXELS {
        return Err(too_large());
    }
    let (w, h) = (decoded.width() as usize, decoded.height() as usize);
    let rgba = decoded.to_rgba8();
    let pixels = rgba
        .as_raw()
        .chunks_exact(4)
        .map(|p| {
            let alpha = u32::from(p[3]);
            ((u32::from(luma(p[0], p[1], p[2])) * alpha + 255 * (255 - alpha)) / 255) as u8
        })
        .collect();
    Ok(Gray { w, h, pixels })
}

fn too_large() -> String {
    tr("Image trop grande (plus de 64 millions de pixels).", "Image too large (over 64 million pixels).").into()
}

fn luma(r: u8, g: u8, b: u8) -> u8 {
    ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000) as u8
}

/// Une façon de présenter l'image au détecteur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Variant {
    Plain,
    Inverted,
    /// Réduite par un entier (2, 3 ou 4).
    Smaller(usize),
    /// Agrandie par un entier (2 ou 3).
    Larger(usize),
}

fn variants(gray: &Gray) -> Vec<Variant> {
    let short = gray.w.min(gray.h);
    let long = gray.w.max(gray.h);
    let mut list = vec![Variant::Plain, Variant::Inverted];
    if short >= 600 {
        list.push(Variant::Smaller(2));
    }
    if short >= 1200 {
        list.push(Variant::Smaller(4));
    } else if short >= 900 {
        list.push(Variant::Smaller(3));
    }
    if long <= 400 {
        list.push(Variant::Larger(2));
        list.push(Variant::Larger(3));
    }
    list
}

/// Image préparée pour une variante, et le rapport entre ses pixels et ceux de l'image d'origine (pour replacer les coins).
fn prepare(gray: &Gray, variant: Variant) -> (Gray, f64) {
    match variant {
        Variant::Plain => (Gray { w: gray.w, h: gray.h, pixels: gray.pixels.clone() }, 1.0),
        Variant::Inverted => (Gray { w: gray.w, h: gray.h, pixels: gray.pixels.iter().map(|p| 255 - p).collect() }, 1.0),
        Variant::Smaller(n) => (shrink(gray, n), 1.0 / n as f64),
        Variant::Larger(n) => (enlarge(gray, n), n as f64),
    }
}

/// Moyenne des blocs de `n` × `n` pixels.
fn shrink(gray: &Gray, n: usize) -> Gray {
    let (w, h) = (gray.w / n, gray.h / n);
    let mut pixels = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            let mut sum = 0u32;
            for dy in 0..n {
                let row = (y * n + dy) * gray.w + x * n;
                sum += gray.pixels[row..row + n].iter().map(|&p| u32::from(p)).sum::<u32>();
            }
            pixels.push((sum / (n * n) as u32) as u8);
        }
    }
    Gray { w, h, pixels }
}

/// Chaque pixel devient un bloc de `n` × `n` pixels identiques.
fn enlarge(gray: &Gray, n: usize) -> Gray {
    let (w, h) = (gray.w * n, gray.h * n);
    let mut pixels = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            pixels.push(gray.pixels[(y / n) * gray.w + x / n]);
        }
    }
    Gray { w, h, pixels }
}

/// Cherche les QR codes de l'image ; s'arrête au premier essai qui en lit au moins un.
pub fn scan(gray: &Gray) -> Scan {
    let mut unreadable = 0;
    for variant in variants(gray) {
        let (image, scale) = prepare(gray, variant);
        let (found, failed) = detect(&image, scale);
        if !found.is_empty() {
            return Scan { found, unreadable: failed };
        }
        unreadable = unreadable.max(failed);
    }
    Scan { found: Vec::new(), unreadable }
}

/// Un essai : codes lus et nombre de codes repérés mais illisibles. Un plantage de la bibliothèque sur une image
/// bizarre compte pour « rien trouvé » au lieu de faire tomber l'outil.
fn detect(image: &Gray, scale: f64) -> (Vec<Found>, usize) {
    catch_unwind(AssertUnwindSafe(|| detect_unchecked(image, scale))).unwrap_or((Vec::new(), 0))
}

fn detect_unchecked(image: &Gray, scale: f64) -> (Vec<Found>, usize) {
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(image.w, image.h, |x, y| image.pixels[y * image.w + x]);
    let (mut found, mut failed) = (Vec::new(), 0);
    for grid in prepared.detect_grids() {
        let mut bytes = Vec::new();
        let Ok(meta) = grid.decode_to(&mut bytes) else {
            failed += 1;
            continue;
        };
        let back = |p: rqrr::Point| ((f64::from(p.x) / scale).round() as i32, (f64::from(p.y) / scale).round() as i32);
        found.push(Found {
            bytes,
            version: meta.version.0,
            level: level_letter(meta.ecc_level),
            corners: [back(grid.bounds[0]), back(grid.bounds[1]), back(grid.bounds[2]), back(grid.bounds[3])],
        });
    }
    (found, failed)
}

/// Les deux bits « niveau » du format QR : 0 = M, 1 = L, 2 = H, 3 = Q (ordre de la norme, qui n'est pas L, M, Q, H).
fn level_letter(bits: u16) -> char {
    match bits {
        1 => 'L',
        0 => 'M',
        3 => 'Q',
        _ => 'H',
    }
}
