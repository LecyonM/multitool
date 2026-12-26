//! Types communs : formats pris en charge, informations trouvées dans un fichier, rapport de lecture.

use multitool_core::i18n::tr;

/// Format reconnu d'après le contenu du fichier (et non son extension).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Jpeg,
    Png,
    Webp,
    Pdf,
    /// Word, Excel, PowerPoint (.docx, .xlsx, .pptx et variantes).
    OoXml,
    /// LibreOffice / OpenDocument (.odt, .ods, .odp…).
    OpenDocument,
}

impl Format {
    pub fn label(self) -> &'static str {
        match self {
            Format::Jpeg => "JPEG",
            Format::Png => "PNG",
            Format::Webp => "WebP",
            Format::Pdf => "PDF",
            Format::OoXml => tr("Office (Word, Excel, PowerPoint)", "Office (Word, Excel, PowerPoint)"),
            Format::OpenDocument => "OpenDocument",
        }
    }
}

/// Nature d'une information : sert à avertir de ce qui est réellement sensible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Position GPS, lieu.
    Location,
    /// Nom, auteur, société, droits d'auteur, légende saisie à la main.
    Person,
    /// Marque, modèle, numéro de série de l'appareil ou de l'objectif.
    Device,
    /// Date de prise de vue, de création, de modification.
    Date,
    /// Logiciel utilisé, version.
    Software,
    /// Identifiant unique de document ou d'image (suit un fichier à la trace).
    Identifier,
    /// Contenu caché : miniature, données après la fin de l'image, données du fabricant.
    Hidden,
    /// Réglages techniques de prise de vue (exposition, focale…), statistiques du document.
    Technical,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Location => tr("position", "location"),
            Kind::Person => tr("auteur", "author"),
            Kind::Device => tr("appareil", "device"),
            Kind::Date => tr("dates", "dates"),
            Kind::Software => tr("logiciel", "software"),
            Kind::Identifier => tr("identifiant", "identifier"),
            Kind::Hidden => tr("contenu caché", "hidden content"),
            Kind::Technical => tr("réglages", "settings"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub group: String,
    pub name: String,
    pub value: String,
    pub kind: Kind,
}

impl Item {
    pub fn new(group: &str, name: impl Into<String>, value: impl Into<String>, kind: Kind) -> Self {
        Self { group: group.to_string(), name: name.into(), value: value.into(), kind }
    }
}

/// Ce que l'on a lu dans un fichier.
#[derive(Debug, Default)]
pub struct Report {
    pub format: Option<Format>,
    pub items: Vec<Item>,
    /// Éléments conservés volontairement dans la copie nettoyée (profil de couleur, orientation).
    pub kept: Vec<String>,
    /// Informations présentes mais que cet outil ne retire pas (commentaires, auteurs des révisions, annotations…).
    pub left_alone: Vec<String>,
    /// Mises en garde sur le nettoyage (signature numérique invalidée…), sans l'empêcher.
    pub cautions: Vec<String>,
    /// Raison pour laquelle le nettoyage est impossible ou risqué (PDF chiffré, objet compressé…).
    pub blocked: Option<String>,
}

impl Report {
    pub fn new(format: Format) -> Self {
        Self { format: Some(format), ..Self::default() }
    }

    pub fn add(&mut self, group: &str, name: impl Into<String>, value: impl Into<String>, kind: Kind) {
        self.items.push(Item::new(group, name, value, kind));
    }

    pub fn is_clean(&self) -> bool {
        self.items.is_empty()
    }

    /// Natures présentes, dans l'ordre d'importance (position d'abord).
    pub fn kinds(&self) -> Vec<Kind> {
        let mut kinds: Vec<Kind> = self.items.iter().map(|i| i.kind).collect();
        kinds.sort();
        kinds.dedup();
        kinds
    }

    pub fn has(&self, kind: Kind) -> bool {
        self.items.iter().any(|i| i.kind == kind)
    }

    /// « position, auteur, dates » : résumé des natures présentes.
    pub fn summary(&self) -> String {
        if self.items.is_empty() {
            return tr("rien", "nothing").to_string();
        }
        self.kinds().iter().map(|k| k.label()).collect::<Vec<_>>().join(", ")
    }
}
