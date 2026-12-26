//! Aiguillage des formats d'image (JPEG, PNG, WebP) reconnus d'après le contenu : utilisé pour un fichier image
//! et pour les images intégrées dans un document Office ou LibreOffice.

use super::model::{Format, Report};
use super::{jpeg, png, webp};

pub fn sniff(data: &[u8]) -> Option<Format> {
    if data.starts_with(&[0xFF, 0xD8]) {
        Some(Format::Jpeg)
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(Format::Png)
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        Some(Format::Webp)
    } else {
        None
    }
}

pub fn read(format: Format, data: &[u8]) -> Result<Report, String> {
    match format {
        Format::Jpeg => jpeg::read(data),
        Format::Png => png::read(data),
        Format::Webp => webp::read(data),
        _ => Err("format d'image inconnu".into()),
    }
}

pub fn clean(format: Format, data: &[u8], keep_orientation: bool) -> Result<Vec<u8>, String> {
    match format {
        Format::Jpeg => jpeg::clean(data, keep_orientation),
        Format::Png => png::clean(data, keep_orientation),
        Format::Webp => webp::clean(data, keep_orientation),
        _ => Err("format d'image inconnu".into()),
    }
}
