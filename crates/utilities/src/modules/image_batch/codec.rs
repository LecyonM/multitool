//! Lecture, redressement, réduction et écriture des images (JPEG, PNG, GIF fixe, BMP, WebP).
//! Le JPEG est lu par `jpeg-decoder` et écrit par `jpeg-encoder` ; les autres formats passent par `image`.

use std::io::Cursor;

use image::codecs::png::{CompressionType, FilterType as PngFilter, PngEncoder};
use image::codecs::webp::WebPEncoder;
use image::imageops::FilterType;
use image::metadata::Orientation;
use image::{ColorType, DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageReader};
use multitool_core::i18n::tr;
use multitool_core::tf;

/// Au-delà, l'image n'est pas ouverte (une petite image PNG peut déclarer des milliards de pixels).
pub const MAX_PIXELS: u64 = 100_000_000;
/// Taille maximale d'un fichier lu.
pub const MAX_FILE: u64 = 256 * 1024 * 1024;
/// Début de fichier suffisant pour lire l'en-tête d'un JPEG (dimensions et orientation).
pub const JPEG_HEAD: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Jpeg,
    Png,
    Gif,
    Bmp,
    Webp,
}

impl Kind {
    pub fn sniff(data: &[u8]) -> Option<Kind> {
        if data.starts_with(&[0xFF, 0xD8]) {
            Some(Kind::Jpeg)
        } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some(Kind::Png)
        } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
            Some(Kind::Gif)
        } else if data.starts_with(b"BM") && data.len() > 26 {
            Some(Kind::Bmp)
        } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
            Some(Kind::Webp)
        } else {
            None
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Jpeg => "JPEG",
            Kind::Png => "PNG",
            Kind::Gif => "GIF",
            Kind::Bmp => "BMP",
            Kind::Webp => "WebP",
        }
    }

    /// Extension habituelle (sans point).
    pub fn extension(self) -> &'static str {
        match self {
            Kind::Jpeg => "jpg",
            Kind::Png => "png",
            Kind::Gif => "gif",
            Kind::Bmp => "bmp",
            Kind::Webp => "webp",
        }
    }
}

/// Ce que l'on sait d'une image sans l'avoir décodée.
#[derive(Debug, Clone)]
pub struct Header {
    pub kind: Kind,
    pub width: u32,
    pub height: u32,
    /// Orientation EXIF (1 à 8) ; 1 si absente.
    pub orientation: u8,
    pub animated: bool,
    /// Le format de départ peut avoir de la transparence (PNG, WebP ou GIF avec canal alpha).
    pub alpha: bool,
}

impl Header {
    /// Dimensions telles qu'on les voit une fois la photo redressée.
    pub fn upright(&self) -> (u32, u32) {
        if (5..=8).contains(&self.orientation) {
            (self.height, self.width)
        } else {
            (self.width, self.height)
        }
    }
}

/// Les messages des bibliothèques d'images sont en anglais : on n'en garde que le constat.
fn damaged<E>(_: E) -> String {
    tr("image illisible ou abîmée", "unreadable or damaged image").into()
}

fn too_big(width: u32, height: u32) -> Option<String> {
    (width as u64 * height as u64 > MAX_PIXELS).then(|| tf!("image trop grande ({width} × {height} pixels)", "image too big ({width} × {height} pixels)"))
}

/// Dimensions et orientation d'un JPEG, lues dans ses segments d'en-tête (jusqu'au premier balayage).
fn jpeg_header(data: &[u8]) -> Result<Header, String> {
    let broken = || tr("JPEG abîmé ou tronqué", "damaged or truncated JPEG").to_string();
    let (mut pos, mut size, mut orientation) = (2usize, None, 1u8);
    loop {
        while data.get(pos) == Some(&0xFF) && data.get(pos + 1) == Some(&0xFF) {
            pos += 1;
        }
        if data.get(pos) != Some(&0xFF) {
            return Err(broken());
        }
        let marker = *data.get(pos + 1).ok_or_else(broken)?;
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            pos += 2;
            continue;
        }
        let length = u16::from_be_bytes([*data.get(pos + 2).ok_or_else(broken)?, *data.get(pos + 3).ok_or_else(broken)?]) as usize;
        let body = data.get(pos + 4..pos + 2 + length).ok_or_else(broken)?;
        match marker {
            0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF if body.len() >= 5 => size = Some((u16::from_be_bytes([body[3], body[4]]) as u32, u16::from_be_bytes([body[1], body[2]]) as u32)),
            0xE1 if body.starts_with(b"Exif\0\0") => {
                if let Some(o) = crate::modules::file_metadata::exif_orientation(&body[6..]).filter(|o| (1..=8).contains(o)) {
                    orientation = o as u8;
                }
            }
            _ => {}
        }
        pos += 2 + length;
    }
    let (width, height) = size.ok_or_else(broken)?;
    Ok(Header { kind: Kind::Jpeg, width, height, orientation, animated: false, alpha: false })
}

/// En-tête d'un fichier : seul le début est lu quand cela suffit (il reste lu en entier pour un GIF, dont il faut compter les images).
pub fn read_header(path: &std::path::Path) -> Result<Header, String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    if size > MAX_FILE {
        return Err(tf!("fichier trop volumineux ({} Mo)", "file too big ({} MB)", size / (1024 * 1024)));
    }
    let mut head = Vec::new();
    (&mut file).take(JPEG_HEAD as u64).read_to_end(&mut head).map_err(|e| e.to_string())?;
    if size as usize <= head.len() || (Kind::sniff(&head) != Some(Kind::Gif) && header(&head).is_ok()) {
        return header(&head);
    }
    header(&std::fs::read(path).map_err(|e| e.to_string())?)
}

/// Lit l'en-tête d'une image : format, dimensions, orientation, animation. `data` peut n'être que le début du fichier.
pub fn header(data: &[u8]) -> Result<Header, String> {
    let kind = Kind::sniff(data).ok_or_else(|| tr("format non pris en charge", "unsupported format").to_string())?;
    let header = if kind == Kind::Jpeg { jpeg_header(data)? } else { other_header(kind, data)? };
    if header.width == 0 || header.height == 0 {
        return Err(tr("image vide", "empty image").into());
    }
    match too_big(header.width, header.height) {
        Some(reason) => Err(reason),
        None => Ok(header),
    }
}

fn other_header(kind: Kind, data: &[u8]) -> Result<Header, String> {
    let reader = ImageReader::new(Cursor::new(data)).with_guessed_format().map_err(damaged)?;
    let mut decoder = reader.into_decoder().map_err(damaged)?;
    let (width, height) = decoder.dimensions();
    let orientation = decoder.orientation().ok().map(orientation_number).unwrap_or(1);
    let alpha = decoder.color_type().has_alpha();
    let animated = match kind {
        Kind::Gif => image::codecs::gif::GifDecoder::new(Cursor::new(data)).map(|d| image::AnimationDecoder::into_frames(d).take(2).filter(Result::is_ok).count() > 1).unwrap_or(false),
        Kind::Png => image::codecs::png::PngDecoder::new(Cursor::new(data)).and_then(|d| d.is_apng()).unwrap_or(false),
        Kind::Webp => image::codecs::webp::WebPDecoder::new(Cursor::new(data)).map(|d| d.has_animation()).unwrap_or(false),
        _ => false,
    };
    Ok(Header { kind, width, height, orientation, animated, alpha })
}

fn orientation_number(o: Orientation) -> u8 {
    match o {
        Orientation::NoTransforms => 1,
        Orientation::FlipHorizontal => 2,
        Orientation::Rotate180 => 3,
        Orientation::FlipVertical => 4,
        Orientation::Rotate90FlipH => 5,
        Orientation::Rotate90 => 6,
        Orientation::Rotate270FlipH => 7,
        Orientation::Rotate270 => 8,
    }
}

/// Image décodée et redressée, avec son profil de couleur.
pub struct Decoded {
    pub image: DynamicImage,
    pub icc: Option<Vec<u8>>,
    pub header: Header,
}

pub fn decode(data: &[u8]) -> Result<Decoded, String> {
    let header = header(data)?;
    if header.animated {
        return Err(tr("image animée (GIF, WebP ou PNG animé) : non prise en charge", "animated image (GIF, WebP or animated PNG): not supported").into());
    }
    let (mut image, icc) = if header.kind == Kind::Jpeg { decode_jpeg(data)? } else { decode_other(data)? };
    if let Some(orientation) = Orientation::from_exif(header.orientation).filter(|o| *o != Orientation::NoTransforms) {
        image.apply_orientation(orientation);
    }
    Ok(Decoded { image, icc, header })
}

fn decode_jpeg(data: &[u8]) -> Result<(DynamicImage, Option<Vec<u8>>), String> {
    let mut decoder = jpeg_decoder::Decoder::new(Cursor::new(data));
    let pixels = decoder.decode().map_err(damaged)?;
    let info = decoder.info().ok_or_else(|| tr("JPEG illisible", "unreadable JPEG").to_string())?;
    let (w, h) = (info.width as u32, info.height as u32);
    let icc = decoder.icc_profile();
    let image = match info.pixel_format {
        jpeg_decoder::PixelFormat::L8 => image::GrayImage::from_raw(w, h, pixels).map(DynamicImage::ImageLuma8),
        jpeg_decoder::PixelFormat::RGB24 => image::RgbImage::from_raw(w, h, pixels).map(DynamicImage::ImageRgb8),
        _ => return Err(tr("JPEG en couleurs CMJN ou 16 bits : non pris en charge", "CMYK or 16-bit JPEG: not supported").into()),
    };
    Ok((image.ok_or_else(|| tr("JPEG illisible", "unreadable JPEG").to_string())?, icc))
}

fn decode_other(data: &[u8]) -> Result<(DynamicImage, Option<Vec<u8>>), String> {
    let reader = ImageReader::new(Cursor::new(data)).with_guessed_format().map_err(damaged)?;
    let mut decoder = reader.into_decoder().map_err(damaged)?;
    let icc = decoder.icc_profile().ok().flatten();
    // L'orientation est appliquée par l'appelant (la même règle pour tous les formats).
    let image = DynamicImage::from_decoder(decoder).map_err(damaged)?;
    Ok((image, icc))
}

/// Réduction aux dimensions données. Une forte réduction passe d'abord par une moyenne par blocs (rapide, sans crénelage), puis par le
/// filtre de Lanczos pour la dernière étape ; l'image est rendue telle quelle si elle a déjà cette taille.
pub fn resize(image: DynamicImage, width: u32, height: u32) -> DynamicImage {
    if image.width() == width && image.height() == height {
        return image;
    }
    let factor = (image.width() / width.max(1)).min(image.height() / height.max(1));
    let image = if factor >= 2 { shrink_by(image, factor) } else { image };
    if image.width() == width && image.height() == height {
        image
    } else {
        image.resize_exact(width, height, FilterType::Lanczos3)
    }
}

/// Moyenne des blocs de `factor` × `factor` pixels (les blocs du bord sont plus petits). Images en 8 bits sans transparence seulement :
/// les autres sont rendues telles quelles et réduites directement par le filtre de Lanczos.
pub(super) fn shrink_by(image: DynamicImage, factor: u32) -> DynamicImage {
    match image {
        DynamicImage::ImageRgb8(img) => {
            let (w, h) = (img.width(), img.height());
            let (raw, nw, nh) = box_average::<3>(img.as_raw(), w as usize, h as usize, factor as usize);
            image::RgbImage::from_raw(nw as u32, nh as u32, raw).map(DynamicImage::ImageRgb8).unwrap_or_else(|| DynamicImage::ImageRgb8(img))
        }
        DynamicImage::ImageLuma8(img) => {
            let (w, h) = (img.width(), img.height());
            let (raw, nw, nh) = box_average::<1>(img.as_raw(), w as usize, h as usize, factor as usize);
            image::GrayImage::from_raw(nw as u32, nh as u32, raw).map(DynamicImage::ImageLuma8).unwrap_or_else(|| DynamicImage::ImageLuma8(img))
        }
        other => other,
    }
}

fn box_average<const N: usize>(raw: &[u8], width: usize, height: usize, factor: usize) -> (Vec<u8>, usize, usize) {
    let (new_w, new_h) = (width.div_ceil(factor), height.div_ceil(factor));
    let mut out = vec![0u8; new_w * new_h * N];
    let mut sums = vec![0u32; new_w * N];
    for ny in 0..new_h {
        sums.fill(0);
        let (y0, y1) = (ny * factor, (ny * factor + factor).min(height));
        for row in raw[y0 * width * N..y1 * width * N].chunks_exact(width * N) {
            for (nx, block) in row.chunks(factor * N).enumerate() {
                for (i, v) in block.iter().enumerate() {
                    sums[nx * N + i % N] += *v as u32;
                }
            }
        }
        for nx in 0..new_w {
            let cols = (nx * factor + factor).min(width) - nx * factor;
            let count = (cols * (y1 - y0)) as u32;
            for c in 0..N {
                out[(ny * new_w + nx) * N + c] = ((sums[nx * N + c] + count / 2) / count) as u8;
            }
        }
    }
    (out, new_w, new_h)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Out {
    Jpeg,
    Png,
    Webp,
}

impl Out {
    pub fn kind(self) -> Kind {
        match self {
            Out::Jpeg => Kind::Jpeg,
            Out::Png => Kind::Png,
            Out::Webp => Kind::Webp,
        }
    }
}

/// Vrai si une image a au moins un pixel qui n'est pas totalement opaque.
pub fn has_transparency(image: &DynamicImage) -> bool {
    if !image.color().has_alpha() {
        return false;
    }
    image.to_rgba8().pixels().any(|p| p.0[3] < 255)
}

/// Image posée sur un fond blanc (le JPEG n'a pas de transparence), en 8 bits.
fn flatten_on_white(image: &DynamicImage) -> DynamicImage {
    let rgba = image.to_rgba8();
    let mut out = image::RgbImage::new(rgba.width(), rgba.height());
    for (x, y, pixel) in rgba.enumerate_pixels() {
        let a = pixel.0[3] as u32;
        let blend = |c: u8| ((c as u32 * a + 255 * (255 - a) + 127) / 255) as u8;
        out.put_pixel(x, y, image::Rgb([blend(pixel.0[0]), blend(pixel.0[1]), blend(pixel.0[2])]));
    }
    DynamicImage::ImageRgb8(out)
}

pub fn encode(image: &DynamicImage, out: Out, quality: u8, icc: Option<&[u8]>) -> Result<Vec<u8>, String> {
    let mut buffer = Vec::new();
    match out {
        Out::Jpeg => encode_jpeg(&mut buffer, image, quality, icc)?,
        Out::Png => {
            let (bytes, color) = png_pixels(image);
            let mut encoder = PngEncoder::new_with_quality(&mut buffer, CompressionType::Best, PngFilter::Adaptive);
            if let Some(profile) = icc {
                let _ = encoder.set_icc_profile(profile.to_vec());
            }
            encoder.write_image(&bytes, image.width(), image.height(), color).map_err(|e| e.to_string())?;
        }
        Out::Webp => {
            let (bytes, color) = eight_bit_pixels(image);
            let mut encoder = WebPEncoder::new_lossless(&mut buffer);
            if let Some(profile) = icc {
                let _ = encoder.set_icc_profile(profile.to_vec());
            }
            encoder.write_image(&bytes, image.width(), image.height(), color).map_err(|e| e.to_string())?;
        }
    }
    Ok(buffer)
}

fn encode_jpeg(buffer: &mut Vec<u8>, image: &DynamicImage, quality: u8, icc: Option<&[u8]>) -> Result<(), String> {
    let (width, height) = (image.width(), image.height());
    if width > u16::MAX as u32 || height > u16::MAX as u32 {
        return Err(tr("trop grande pour le JPEG (65 535 pixels au plus par côté)", "too big for JPEG (65,535 pixels at most per side)").into());
    }
    let gray = matches!(image.color(), ColorType::L8 | ColorType::L16) || (matches!(image.color(), ColorType::La8 | ColorType::La16) && !has_transparency(image));
    let (bytes, color) = if gray {
        (image.to_luma8().into_raw(), jpeg_encoder::ColorType::Luma)
    } else if has_transparency(image) {
        (flatten_on_white(image).to_rgb8().into_raw(), jpeg_encoder::ColorType::Rgb)
    } else {
        (image.to_rgb8().into_raw(), jpeg_encoder::ColorType::Rgb)
    };
    let mut encoder = jpeg_encoder::Encoder::new(buffer, quality.clamp(1, 100));
    encoder.set_optimized_huffman_tables(true);
    if !gray {
        // 4:2:0 : la couleur est moins détaillée que la luminosité, sans différence visible à qualité courante.
        encoder.set_sampling_factor(if quality >= 92 { jpeg_encoder::SamplingFactor::R_4_4_4 } else { jpeg_encoder::SamplingFactor::R_4_2_0 });
    }
    if let Some(profile) = icc {
        encoder.add_icc_profile(profile).map_err(|e| e.to_string())?;
    }
    encoder.encode(&bytes, width as u16, height as u16, color).map_err(|e| e.to_string())
}

fn png_pixels(image: &DynamicImage) -> (Vec<u8>, ExtendedColorType) {
    let native = |samples: Vec<u16>| -> Vec<u8> { samples.into_iter().flat_map(u16::to_ne_bytes).collect() };
    match image.color() {
        ColorType::L16 | ColorType::La16 | ColorType::Rgb16 | ColorType::Rgba16 => {
            let gray = matches!(image.color(), ColorType::L16 | ColorType::La16);
            match (gray, has_transparency(image)) {
                (true, false) => (native(image.to_luma16().into_raw()), ExtendedColorType::L16),
                (true, true) => (native(image.to_luma_alpha16().into_raw()), ExtendedColorType::La16),
                (false, false) => (native(image.to_rgb16().into_raw()), ExtendedColorType::Rgb16),
                (false, true) => (native(image.to_rgba16().into_raw()), ExtendedColorType::Rgba16),
            }
        }
        _ => eight_bit_pixels(image),
    }
}

/// Octets en 8 bits par canal : niveaux de gris, gris + transparence, RVB ou RVBA (la transparence n'est gardée que si elle sert).
fn eight_bit_pixels(image: &DynamicImage) -> (Vec<u8>, ExtendedColorType) {
    let gray = matches!(image.color(), ColorType::L8 | ColorType::L16 | ColorType::La8 | ColorType::La16);
    let alpha = has_transparency(image);
    match (gray, alpha) {
        (true, false) => (image.to_luma8().into_raw(), ExtendedColorType::L8),
        (true, true) => (image.to_luma_alpha8().into_raw(), ExtendedColorType::La8),
        (false, false) => (image.to_rgb8().into_raw(), ExtendedColorType::Rgb8),
        (false, true) => (image.to_rgba8().into_raw(), ExtendedColorType::Rgba8),
    }
}

/// Écart moyen absolu (0 à 255) entre deux images de mêmes dimensions, sur les canaux couleur (utilisé par les tests).
#[cfg(test)]
pub fn mean_error(a: &DynamicImage, b: &DynamicImage) -> Option<f64> {
    if a.width() != b.width() || a.height() != b.height() {
        return None;
    }
    let (a, b) = (flatten_on_white(a).to_rgb8(), flatten_on_white(b).to_rgb8());
    let total: u64 = a.as_raw().iter().zip(b.as_raw()).map(|(x, y)| x.abs_diff(*y) as u64).sum();
    Some(total as f64 / a.as_raw().len().max(1) as f64)
}

/// Écart moyen absolu (0 à 255) entre les moyennes par blocs de 8 × 8 pixels de deux images de mêmes dimensions. Contrairement à l'écart
/// pixel par pixel, il ne dépend presque pas du bruit de compression : il ne s'éloigne que si l'image est décalée, brouillée ou a ses
/// couleurs inversées.
pub fn block_error(a: &DynamicImage, b: &DynamicImage) -> Option<f64> {
    if a.width() != b.width() || a.height() != b.height() {
        return None;
    }
    let (a, b) = (flatten_on_white(a).to_rgb8(), flatten_on_white(b).to_rgb8());
    let (w, h) = (a.width() as usize, a.height() as usize);
    let (mut total, mut count) = (0.0f64, 0u64);
    for by in (0..h).step_by(8) {
        for bx in (0..w).step_by(8) {
            let (mut sum_a, mut sum_b, mut n) = ([0u32; 3], [0u32; 3], 0u32);
            for y in by..(by + 8).min(h) {
                for x in bx..(bx + 8).min(w) {
                    let (p, q) = (a.get_pixel(x as u32, y as u32).0, b.get_pixel(x as u32, y as u32).0);
                    for c in 0..3 {
                        sum_a[c] += p[c] as u32;
                        sum_b[c] += q[c] as u32;
                    }
                    n += 1;
                }
            }
            for c in 0..3 {
                total += (sum_a[c] as f64 - sum_b[c] as f64).abs() / n as f64;
                count += 1;
            }
        }
    }
    Some(total / count.max(1) as f64)
}
