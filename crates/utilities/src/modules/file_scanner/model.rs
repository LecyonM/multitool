//! Types communs de l'analyse d'un fichier.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Level {
    pub fn label(self) -> &'static str {
        match self {
            Level::Critical => "Critique",
            Level::High => "Élevée",
            Level::Medium => "Moyenne",
            Level::Low => "Faible",
            Level::Info => "Information",
        }
    }

    /// Poids dans la note de risque.
    pub fn weight(self) -> u32 {
        match self {
            Level::Critical => 60,
            Level::High => 25,
            Level::Medium => 10,
            Level::Low => 3,
            Level::Info => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
    pub advice: String,
}

impl Finding {
    pub fn new(level: Level, title: &str, detail: impl Into<String>, advice: &str) -> Self {
        Finding { level, title: title.into(), detail: detail.into(), advice: advice.into() }
    }

    pub fn info(title: &str, detail: impl Into<String>) -> Self {
        Finding::new(Level::Info, title, detail, "")
    }
}

/// Famille du contenu, décidée d'après les premiers octets (jamais d'après l'extension seule).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Executable,
    Script,
    Shortcut,
    Document,
    Archive,
    DiskImage,
    Image,
    Media,
    Database,
    Text,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pe,
    Elf,
    MachO,
    Zip,
    Ole,
    Pdf,
    Rtf,
    Lnk,
    Rar,
    SevenZip,
    Gzip,
    Iso,
    Sqlite,
    Png,
    Jpeg,
    Gif,
    Script,
    Html,
    Text,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detected {
    pub format: Format,
    pub class: Class,
    pub label: &'static str,
}

/// Extrait lisible d'un texte : une ligne, 90 caractères au plus, caractères de contrôle remplacés.
pub fn snippet(text: &str) -> String {
    let one: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let one = one.trim();
    if one.chars().count() > 90 {
        format!("{}…", one.chars().take(90).collect::<String>())
    } else {
        one.to_string()
    }
}

/// Entropie de Shannon en bits par octet (0 à 8). Au-delà de 7,2 : données chiffrées ou compressées.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}
