//! Empreinte visuelle d'une image, pour retrouver la même photo redimensionnée, recompressée ou légèrement
//! retouchée (« Détecteur de doublons », mode « images semblables »).
//!
//! Principe (« dHash ») : l'image est réduite à une grille de 17 × 17 zones de gris (moyenne de chaque zone),
//! puis on note, pour chaque zone, si elle est plus claire ou plus sombre que sa voisine de droite et que sa
//! voisine du dessous. Ce motif de contrastes survit à un changement de taille, à la compression et à un
//! réglage de luminosité ou de contraste ; deux images sont « semblables » quand peu de leurs 1024 repères
//! diffèrent. Les JPEG sont décodés directement à taille réduite (1/2, 1/4 ou 1/8), ce qui rend l'analyse
//! d'une photothèque rapide ; les autres formats passent par la bibliothèque `image`.
//!
//! Limites : une image tournée ou retournée n'a pas la même empreinte, la rotation EXIF n'est pas appliquée,
//! et une image presque uniforme (aplat, ciel sans détail) n'a pas assez de contrastes pour être comparée.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Côté de la grille de comparaison (la grille de zones fait un cran de plus pour comparer les voisines).
const GRID: usize = 16;
const CELLS: usize = GRID + 1;
/// Nombre de repères d'une empreinte : 4 plans (plus clair / plus sombre que la voisine de droite, idem en bas).
pub const BITS: u32 = (GRID * GRID * 4) as u32;
const WORDS: usize = (GRID * GRID * 4) / 64;
/// Écart de gris (sur 255) en dessous duquel deux zones voisines sont considérées comme égales : le bruit de compression ne compte pas.
const MARGIN: f32 = 2.0;
/// Écart de gris entre la zone la plus claire et la plus sombre en dessous duquel l'image est « uniforme ».
const FLAT_RANGE: f32 = 12.0;

const MAX_FILE: u64 = 200 * 1024 * 1024;
const MAX_PIXELS: u64 = 200_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub width: u32,
    pub height: u32,
    bits: [u64; WORDS],
}

impl Fingerprint {
    /// Nombre de repères différents entre deux empreintes (0 = même motif, `BITS` = tout diffère).
    pub fn distance(&self, other: &Self) -> u32 {
        self.bits.iter().zip(&other.bits).map(|(a, b)| (a ^ b).count_ones()).sum()
    }

    pub fn pixels(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }
}

/// Écarts maximaux (sur `BITS`) des trois sensibilités : environ 6 %, 12 % et 20 % des repères.
pub const STRICT: u32 = 61;
pub const NORMAL: u32 = 122;
pub const LARGE: u32 = 204;

/// Ressemblance en pourcent (100 = même motif) pour un écart donné.
pub fn similarity_percent(distance: u32) -> u32 {
    100 - (distance.min(BITS) * 100 + BITS / 2) / BITS
}

/// Vrai si la raison d'écart d'une image dit qu'elle est trop uniforme pour être comparée (dans les deux langues).
pub fn is_too_flat(reason: &str) -> bool {
    reason.contains("uniforme") || reason.contains("too uniform")
}

/// Vrai si l'extension est celle d'un format que l'on sait lire.
pub fn is_image(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp"))
}

/// Empreinte d'un fichier image ; l'erreur dit pourquoi le fichier est écarté (illisible, trop grand, format inconnu, trop uniforme).
pub fn fingerprint(path: &Path) -> Result<Fingerprint, String> {
    let meta = std::fs::metadata(path).map_err(|e| tf!("illisible ({e})", "unreadable ({e})"))?;
    if meta.len() > MAX_FILE {
        return Err(tr("fichier trop volumineux (plus de 200 Mo)", "file too large (over 200 MB)").into());
    }
    let mut file = File::open(path).map_err(|e| tf!("illisible ({e})", "unreadable ({e})"))?;
    let mut magic = [0u8; 3];
    let read = file.read(&mut magic).map_err(|e| tf!("illisible ({e})", "unreadable ({e})"))?;
    drop(file);
    let (width, height, gray) = if read == 3 && magic == [0xFF, 0xD8, 0xFF] { decode_jpeg(path)? } else { decode_other(path)? };
    if width == 0 || height == 0 || gray.w == 0 || gray.h == 0 || gray.pixels.len() != gray.w * gray.h {
        return Err(tr("image vide", "empty image").into());
    }
    let grid = grid_of(&gray);
    let (min, max) = grid.iter().fold((f32::MAX, f32::MIN), |(lo, hi), v| (lo.min(*v), hi.max(*v)));
    if max - min < FLAT_RANGE {
        return Err(tr("image trop uniforme pour être comparée", "image too uniform to be compared").into());
    }
    Ok(Fingerprint { width, height, bits: bits_of(&grid) })
}

/// Niveaux de gris d'une image (éventuellement réduite à la lecture).
struct Gray {
    w: usize,
    h: usize,
    pixels: Vec<u8>,
}

/// JPEG lu à taille réduite : renvoie les dimensions d'origine et les gris de l'image réduite.
fn decode_jpeg(path: &Path) -> Result<(u32, u32, Gray), String> {
    let file = File::open(path).map_err(|e| tf!("illisible ({e})", "unreadable ({e})"))?;
    let mut decoder = jpeg_decoder::Decoder::new(BufReader::new(file));
    decoder.read_info().map_err(|e| tf!("JPEG invalide ({e})", "invalid JPEG ({e})"))?;
    let info = decoder.info().ok_or(tr("JPEG invalide", "invalid JPEG"))?;
    let (width, height) = (u32::from(info.width), u32::from(info.height));
    if u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(tr("image trop grande (plus de 200 millions de pixels)", "image too large (over 200 million pixels)").into());
    }
    // On demande 64 points sur le petit côté : assez pour une grille de 17 zones, et jusqu'à 64 fois moins de calcul.
    let short = u32::from(info.width.min(info.height)).max(1);
    let scale = |side: u16| (u32::from(side) * 64 / short).clamp(1, u32::from(u16::MAX)) as u16;
    let (out_w, out_h) = decoder.scale(scale(info.width), scale(info.height)).map_err(|e| tf!("JPEG invalide ({e})", "invalid JPEG ({e})"))?;
    let pixels = decoder.decode().map_err(|e| tf!("JPEG invalide ({e})", "invalid JPEG ({e})"))?;
    let info = decoder.info().ok_or(tr("JPEG invalide", "invalid JPEG"))?;
    let count = usize::from(out_w) * usize::from(out_h);
    let pixels: Vec<u8> = match info.pixel_format {
        jpeg_decoder::PixelFormat::L8 => pixels,
        jpeg_decoder::PixelFormat::L16 => pixels.chunks_exact(2).map(|c| c[0]).collect(),
        jpeg_decoder::PixelFormat::RGB24 => pixels.chunks_exact(3).map(|c| luma(c[0], c[1], c[2])).collect(),
        jpeg_decoder::PixelFormat::CMYK32 => return Err(tr("JPEG en couleurs CMJN non pris en charge", "CMYK JPEG not supported").into()),
    };
    if pixels.len() != count {
        return Err(tr("JPEG invalide (taille de l'image décodée inattendue)", "invalid JPEG (unexpected size of the decoded image)").into());
    }
    Ok((width, height, Gray { w: usize::from(out_w), h: usize::from(out_h), pixels }))
}

/// PNG, GIF (première image), BMP, WebP : décodage complet puis conversion en niveaux de gris.
fn decode_other(path: &Path) -> Result<(u32, u32, Gray), String> {
    // Le format se devine au contenu seulement : une extension trompeuse ne compte pas.
    let file = File::open(path).map_err(|e| tf!("illisible ({e})", "unreadable ({e})"))?;
    let mut reader = image::ImageReader::new(BufReader::new(file)).with_guessed_format().map_err(|e| tf!("illisible ({e})", "unreadable ({e})"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(40_000);
    limits.max_image_height = Some(40_000);
    limits.max_alloc = Some(1024 * 1024 * 1024);
    reader.limits(limits);
    if reader.format().is_none() {
        return Err(tr("format d'image non reconnu", "unrecognised image format").into());
    }
    let decoded = reader.decode().map_err(|e| tf!("image invalide ({e})", "invalid image ({e})"))?;
    let (width, height) = (decoded.width(), decoded.height());
    if u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(tr("image trop grande (plus de 200 millions de pixels)", "image too large (over 200 million pixels)").into());
    }
    let pixels = decoded.to_luma8().into_raw();
    Ok((width, height, Gray { w: width as usize, h: height as usize, pixels }))
}

fn luma(r: u8, g: u8, b: u8) -> u8 {
    ((u32::from(r) * 299 + u32::from(g) * 587 + u32::from(b) * 114) / 1000) as u8
}

/// Moyenne de gris de chaque zone d'une grille de 17 × 17 (une zone couvre au moins un pixel).
fn grid_of(image: &Gray) -> Vec<f32> {
    let (w, h, gray) = (image.w, image.h, &image.pixels);
    let mut grid = vec![0f32; CELLS * CELLS];
    for gy in 0..CELLS {
        let y0 = (gy * h / CELLS).min(h - 1);
        let y1 = ((gy + 1) * h / CELLS).max(y0 + 1).min(h);
        for gx in 0..CELLS {
            let x0 = (gx * w / CELLS).min(w - 1);
            let x1 = ((gx + 1) * w / CELLS).max(x0 + 1).min(w);
            let mut sum = 0u64;
            for y in y0..y1 {
                sum += gray[y * w + x0..y * w + x1].iter().map(|v| u64::from(*v)).sum::<u64>();
            }
            grid[gy * CELLS + gx] = sum as f32 / ((y1 - y0) * (x1 - x0)) as f32;
        }
    }
    grid
}

fn bits_of(grid: &[f32]) -> [u64; WORDS] {
    let mut bits = [0u64; WORDS];
    let mut index = 0usize;
    let mut set = |on: bool| {
        if on {
            bits[index / 64] |= 1 << (index % 64);
        }
        index += 1;
    };
    // Plans 1 et 2 : voisine de droite ; plans 3 et 4 : voisine du dessous. Chaque plan note « plus clair » ou « plus sombre ».
    for (dx, dy) in [(1usize, 0usize), (0, 1)] {
        for lighter in [true, false] {
            for y in 0..GRID {
                for x in 0..GRID {
                    let here = grid[y * CELLS + x];
                    let next = grid[(y + dy) * CELLS + x + dx];
                    set(if lighter { here > next + MARGIN } else { next > here + MARGIN });
                }
            }
        }
    }
    bits
}

#[cfg(test)]
pub mod testing {
    //! Images de test fabriquées par le code : une « scène » de taches de couleur déterminée par un numéro.

    use image::{Rgb, RgbImage};

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> f32 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((self.0 >> 33) as f32) / (1u64 << 31) as f32
        }
    }

    /// Image de `w` × `h` pixels : dégradé de fond et quelques taches rondes, rectangles et traits dont la place ne dépend que de `seed`.
    pub fn scene(seed: u64, w: u32, h: u32) -> RgbImage {
        let mut rng = Lcg(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD1B5_4A32_D192_ED03);
        for _ in 0..4 {
            rng.next();
        }
        let base: [f32; 3] = [rng.next() * 160.0, rng.next() * 160.0, rng.next() * 160.0];
        let tilt = (rng.next() - 0.5) * 120.0;
        let blobs: Vec<(f32, f32, f32, [f32; 3])> = (0..9)
            .map(|_| (rng.next(), rng.next(), 0.06 + rng.next() * 0.22, [rng.next() * 255.0, rng.next() * 255.0, rng.next() * 255.0]))
            .collect();
        let bars: Vec<(f32, f32, f32, f32, [f32; 3])> = (0..4)
            .map(|_| (rng.next() * 0.8, rng.next() * 0.8, 0.05 + rng.next() * 0.25, 0.05 + rng.next() * 0.25, [rng.next() * 255.0, rng.next() * 255.0, rng.next() * 255.0]))
            .collect();
        RgbImage::from_fn(w, h, |px, py| {
            let (x, y) = (px as f32 / w as f32, py as f32 / h as f32);
            let mut color = [base[0] + tilt * x, base[1] + tilt * y, base[2] + tilt * (x + y) / 2.0];
            for (cx, cy, r, tint) in &blobs {
                let d = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt();
                if d < *r {
                    let k = 1.0 - d / r;
                    for c in 0..3 {
                        color[c] = color[c] * (1.0 - k) + tint[c] * k;
                    }
                }
            }
            for (bx, by, bw, bh, tint) in &bars {
                if x >= *bx && x < bx + bw && y >= *by && y < by + bh {
                    color = *tint;
                }
            }
            Rgb([color[0].clamp(0.0, 255.0) as u8, color[1].clamp(0.0, 255.0) as u8, color[2].clamp(0.0, 255.0) as u8])
        })
    }

    pub fn save_png(image: &RgbImage, path: &std::path::Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        image.save_with_format(path, image::ImageFormat::Png).unwrap();
    }

    pub fn save_jpeg(image: &RgbImage, path: &std::path::Path, quality: u8) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let encoder = jpeg_encoder::Encoder::new_file(path, quality).unwrap();
        encoder.encode(image.as_raw(), image.width() as u16, image.height() as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;
    use crate::modules::disk_tools::walk::testing::{put, scratch};
    use image::imageops::{resize, FilterType};
    use std::path::PathBuf;

    fn print_of(image: &image::RgbImage, dir: &Path, name: &str) -> Fingerprint {
        let path: PathBuf = dir.join(name);
        save_png(image, &path);
        fingerprint(&path).unwrap()
    }

    #[test]
    fn copies_that_were_resized_recompressed_or_brightened_stay_close() {
        let root = scratch("hash-close");
        let base = scene(1, 480, 360);
        let reference = print_of(&base, &root, "base.png");
        assert_eq!((reference.width, reference.height), (480, 360));
        let variants = [
            ("moitié", resize(&base, 240, 180, FilterType::Triangle)),
            ("vignette", resize(&base, 96, 72, FilterType::Triangle)),
            ("agrandie", resize(&base, 960, 720, FilterType::CatmullRom)),
            ("plus claire", image::imageops::brighten(&base, 25)),
        ];
        for (name, image) in &variants {
            let d = reference.distance(&print_of(image, &root, "v.png"));
            assert!(d <= STRICT, "{name} : écart {d}");
        }
        // JPEG : lu à taille réduite, comparé à l'original en PNG.
        for quality in [90u8, 60, 30] {
            save_jpeg(&base, &root.join("q.jpg"), quality);
            let jpeg = fingerprint(&root.join("q.jpg")).unwrap();
            assert_eq!((jpeg.width, jpeg.height), (480, 360));
            let d = reference.distance(&jpeg);
            assert!(d <= STRICT, "JPEG qualité {quality} : écart {d}");
        }
        // Retouches plus marquées : acceptées à la sensibilité normale seulement.
        let contrast = print_of(&image::imageops::contrast(&base, 20.0), &root, "c.png");
        let cropped = print_of(&image::imageops::crop_imm(&base, 9, 7, 462, 346).to_image(), &root, "r.png");
        for (name, d) in [("contraste", reference.distance(&contrast)), ("recadrage 3 %", reference.distance(&cropped))] {
            assert!(d <= NORMAL, "{name} : écart {d}");
        }
    }

    #[test]
    fn unrelated_images_are_far_apart() {
        let root = scratch("hash-far");
        let reference = print_of(&scene(1, 320, 240), &root, "base.png");
        for seed in 2..14 {
            let other = print_of(&scene(seed, 320, 240), &root, "o.png");
            let d = reference.distance(&other);
            assert!(d > LARGE, "scène {seed} : écart {d}");
        }
        assert_eq!(reference.distance(&reference), 0);
    }

    #[test]
    fn every_supported_format_gives_the_same_fingerprint_family() {
        use image::ImageFormat::{Bmp, Gif, Png, WebP};
        let root = scratch("hash-formats");
        let base = scene(7, 300, 200);
        let reference = print_of(&base, &root, "ref.png");
        for (name, format) in [("a.bmp", Bmp), ("a.gif", Gif), ("a.webp", WebP), ("a.PNG", Png)] {
            let path = root.join(name);
            base.save_with_format(&path, format).unwrap();
            assert!(is_image(&path), "{name}");
            let f = fingerprint(&path).unwrap_or_else(|e| panic!("{name} : {e}"));
            assert_eq!((f.width, f.height), (300, 200), "{name}");
            // GIF réduit à 256 couleurs : un peu plus loin, mais bien en deçà d'une autre image.
            assert!(reference.distance(&f) <= NORMAL, "{name} : écart {}", reference.distance(&f));
        }
        // JPEG reconnu au contenu, quelle que soit l'extension.
        save_jpeg(&base, &root.join("sans-extension"), 85);
        assert_eq!(fingerprint(&root.join("sans-extension")).unwrap().width, 300);
        assert!(!is_image(&root.join("notes.txt")) && !is_image(&root.join("sans-extension")));
    }

    #[test]
    fn unusable_files_are_refused_with_a_reason() {
        let root = scratch("hash-bad");
        // Aplat : rien à comparer.
        let flat = image::RgbImage::from_pixel(200, 200, image::Rgb([120, 120, 120]));
        save_png(&flat, &root.join("aplat.png"));
        assert!(fingerprint(&root.join("aplat.png")).unwrap_err().contains("uniforme"));
        // Faux fichiers.
        put(&root.join("texte.png"), b"ceci n'est pas une image");
        assert!(fingerprint(&root.join("texte.png")).is_err());
        put(&root.join("vide.jpg"), b"");
        assert!(fingerprint(&root.join("vide.jpg")).is_err());
        put(&root.join("faux.jpg"), &[0xFF, 0xD8, 0xFF, 0xE0, 0, 0, 0, 0]);
        assert!(fingerprint(&root.join("faux.jpg")).unwrap_err().contains("JPEG invalide"));
        // JPEG coupé en plein milieu : une erreur, pas de panique.
        save_jpeg(&scene(3, 200, 150), &root.join("entier.jpg"), 80);
        let bytes = std::fs::read(root.join("entier.jpg")).unwrap();
        put(&root.join("coupe.jpg"), &bytes[..bytes.len() / 2]);
        let _ = fingerprint(&root.join("coupe.jpg"));
        assert!(fingerprint(&root.join("absent.png")).unwrap_err().contains("illisible"));
        // Dimensions déraisonnables : refusées avant tout calcul.
        let wide = image::GrayImage::from_pixel(40_001, 1, image::Luma([9]));
        wide.save_with_format(root.join("large.png"), image::ImageFormat::Png).unwrap();
        assert!(fingerprint(&root.join("large.png")).is_err());
    }

    #[test]
    fn odd_shapes_do_not_break_the_grid() {
        let root = scratch("hash-shapes");
        for (w, h) in [(2000u32, 100u32), (100, 2000), (16, 16), (5, 5), (1, 40), (40, 1), (17, 17)] {
            let image = scene(11, w, h);
            save_png(&image, &root.join("p.png"));
            save_jpeg(&image, &root.join("p.jpg"), 90);
            for name in ["p.png", "p.jpg"] {
                match fingerprint(&root.join(name)) {
                    Ok(f) => assert_eq!((f.width, f.height), (w, h), "{name} {w}x{h}"),
                    Err(e) => assert!(e.contains("uniforme"), "{name} {w}x{h} : {e}"),
                }
            }
        }
    }

    #[test]
    fn similarity_is_a_percentage() {
        assert_eq!(similarity_percent(0), 100);
        assert_eq!(similarity_percent(BITS), 0);
        assert_eq!(similarity_percent(BITS * 2), 0);
        assert_eq!(similarity_percent(STRICT), 94);
        const { assert!(STRICT < NORMAL && NORMAL < LARGE && LARGE < BITS / 3) };
    }
}
