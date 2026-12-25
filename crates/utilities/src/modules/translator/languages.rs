//! Langues proposées, des plus parlées au monde aux moins parlées (locuteurs natifs et seconds).

use multitool_core::i18n::tr;

/// `(code, nom en français, nom en anglais)`. Les codes sont ceux attendus par MyMemory (ISO 639-1, `zh-CN`, `zh-TW`).
pub const LANGUAGES: &[(&str, &str, &str)] = &[
    ("en", "Anglais", "English"),
    ("zh-CN", "Chinois (mandarin, simplifié)", "Chinese (Mandarin, simplified)"),
    ("hi", "Hindi", "Hindi"),
    ("es", "Espagnol", "Spanish"),
    ("fr", "Français", "French"),
    ("ar", "Arabe", "Arabic"),
    ("bn", "Bengali", "Bengali"),
    ("pt", "Portugais", "Portuguese"),
    ("ru", "Russe", "Russian"),
    ("ur", "Ourdou", "Urdu"),
    ("id", "Indonésien", "Indonesian"),
    ("de", "Allemand", "German"),
    ("ja", "Japonais", "Japanese"),
    ("sw", "Swahili", "Swahili"),
    ("mr", "Marathi", "Marathi"),
    ("te", "Télougou", "Telugu"),
    ("tr", "Turc", "Turkish"),
    ("ta", "Tamoul", "Tamil"),
    ("vi", "Vietnamien", "Vietnamese"),
    ("ko", "Coréen", "Korean"),
    ("it", "Italien", "Italian"),
    ("th", "Thaï", "Thai"),
    ("gu", "Gujarati", "Gujarati"),
    ("fa", "Persan", "Persian"),
    ("pl", "Polonais", "Polish"),
    ("uk", "Ukrainien", "Ukrainian"),
    ("pa", "Pendjabi", "Punjabi"),
    ("kn", "Kannada", "Kannada"),
    ("ml", "Malayalam", "Malayalam"),
    ("ms", "Malais", "Malay"),
    ("jv", "Javanais", "Javanese"),
    ("ha", "Haoussa", "Hausa"),
    ("my", "Birman", "Burmese"),
    ("ro", "Roumain", "Romanian"),
    ("nl", "Néerlandais", "Dutch"),
    ("am", "Amharique", "Amharic"),
    ("yo", "Yoruba", "Yoruba"),
    ("ne", "Népalais", "Nepali"),
    ("si", "Cingalais", "Sinhala"),
    ("km", "Khmer", "Khmer"),
    ("fil", "Filipino (tagalog)", "Filipino (Tagalog)"),
    ("el", "Grec", "Greek"),
    ("cs", "Tchèque", "Czech"),
    ("sv", "Suédois", "Swedish"),
    ("hu", "Hongrois", "Hungarian"),
    ("he", "Hébreu", "Hebrew"),
    ("zh-TW", "Chinois (traditionnel)", "Chinese (traditional)"),
    ("bg", "Bulgare", "Bulgarian"),
    ("da", "Danois", "Danish"),
    ("fi", "Finnois", "Finnish"),
    ("no", "Norvégien", "Norwegian"),
    ("sk", "Slovaque", "Slovak"),
    ("sr", "Serbe", "Serbian"),
    ("hr", "Croate", "Croatian"),
    ("ca", "Catalan", "Catalan"),
    ("lt", "Lituanien", "Lithuanian"),
    ("lv", "Letton", "Latvian"),
    ("et", "Estonien", "Estonian"),
    ("sl", "Slovène", "Slovenian"),
    ("af", "Afrikaans", "Afrikaans"),
    ("az", "Azéri", "Azerbaijani"),
    ("kk", "Kazakh", "Kazakh"),
    ("uz", "Ouzbek", "Uzbek"),
    ("hy", "Arménien", "Armenian"),
    ("ka", "Géorgien", "Georgian"),
];

/// Valeur du menu « langue d'origine » pour laisser le service deviner la langue.
pub const AUTO: &str = "auto";

/// Nom d'une langue dans la langue de l'interface, ou le code lui-même s'il est inconnu.
pub fn name_of(code: &str) -> &str {
    LANGUAGES.iter().find(|(known, _, _)| *known == code).map_or(code, |(_, fr, en)| tr(fr, en))
}

/// Les langues proposées sous la forme `(code, nom)` attendue par un menu déroulant, dans la langue de l'interface.
pub fn options() -> Vec<(&'static str, &'static str)> {
    LANGUAGES.iter().map(|(code, fr, en)| (*code, tr(fr, en))).collect()
}

/// Vrai si le code de langue (`fr`, `en`, `zh-CN`…) fait partie des langues proposées.
pub fn is_known(code: &str) -> bool {
    LANGUAGES.iter().any(|(known, _, _)| *known == code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn codes_and_names_are_unique() {
        let codes: HashSet<_> = LANGUAGES.iter().map(|(c, _, _)| *c).collect();
        let names: HashSet<_> = LANGUAGES.iter().map(|(_, n, _)| *n).collect();
        let english: HashSet<_> = LANGUAGES.iter().map(|(_, _, n)| *n).collect();
        assert_eq!(english.len(), LANGUAGES.len());
        assert_eq!(codes.len(), LANGUAGES.len());
        assert_eq!(names.len(), LANGUAGES.len());
    }

    #[test]
    fn the_most_spoken_languages_are_all_there() {
        for code in ["en", "zh-CN", "hi", "es", "fr", "ar", "bn", "pt", "ru", "ur", "id", "de", "ja"] {
            assert!(is_known(code), "{code}");
        }
        assert!(LANGUAGES.len() >= 60);
    }

    #[test]
    fn lookup_falls_back_to_the_code() {
        assert_eq!(name_of("fr"), "Français");
        multitool_core::i18n::with_lang(multitool_core::i18n::Lang::En, || {
            assert_eq!(name_of("fr"), "French");
            assert_eq!(options()[0], ("en", "English"));
        });
        assert_eq!(options()[0], ("en", "Anglais"));
        assert_eq!(name_of("xx"), "xx");
        assert!(!is_known(AUTO));
    }
}
