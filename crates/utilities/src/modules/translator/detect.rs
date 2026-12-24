//! Détection locale (sans internet) de la langue d'un texte : écriture dominante, puis mots courants
//! pour départager les langues à alphabet latin. C'est une estimation : elle sert à informer, pas à décider.

/// Langues reconnues par leurs mots courants.
const WORDS: &[(&str, &[&str])] = &[
    ("fr", &["le", "la", "les", "des", "est", "une", "un", "et", "que", "pour", "dans", "pas", "qui", "sur", "avec", "ce", "au", "du", "je", "vous", "nous", "ne", "en", "il", "elle"]),
    ("en", &["the", "and", "is", "are", "of", "to", "in", "that", "it", "for", "you", "with", "this", "not", "on", "be", "was", "have", "we", "they", "what"]),
    ("es", &["el", "la", "los", "las", "de", "que", "y", "en", "un", "una", "es", "por", "con", "para", "no", "se", "su", "al", "lo", "como", "pero", "más"]),
    ("de", &["der", "die", "das", "und", "ist", "nicht", "ein", "eine", "zu", "mit", "den", "von", "auf", "für", "ich", "sie", "es", "im", "dem", "auch"]),
    ("it", &["il", "lo", "la", "gli", "le", "di", "che", "e", "è", "un", "una", "per", "con", "non", "sono", "del", "della", "ma", "più", "come"]),
    ("pt", &["o", "a", "os", "as", "de", "que", "e", "do", "da", "em", "um", "uma", "para", "com", "não", "se", "por", "mais", "são", "você"]),
    ("nl", &["de", "het", "een", "en", "van", "is", "dat", "op", "te", "in", "niet", "met", "voor", "zijn", "ik", "je", "ze", "ook", "maar"]),
];

/// Langue probable d'un caractère d'après son écriture (cyrillique, arabe, hébreu, hindi, thaï, japonais, coréen, chinois, grec) ; `None` pour l'alphabet latin et les autres.
fn script_of(c: char) -> Option<&'static str> {
    match c as u32 {
        0x0400..=0x04FF => Some("ru"),
        0x0600..=0x06FF => Some("ar"),
        0x0590..=0x05FF => Some("he"),
        0x0900..=0x097F => Some("hi"),
        0x0E00..=0x0E7F => Some("th"),
        0x3040..=0x30FF => Some("ja"),
        0xAC00..=0xD7AF => Some("ko"),
        0x4E00..=0x9FFF => Some("zh-CN"),
        0x0370..=0x03FF => Some("el"),
        _ => None,
    }
}

/// Code de langue probable et fiabilité (0 à 100), ou `None` si le texte est trop court ou trop ambigu.
pub fn detect(text: &str) -> Option<(&'static str, u32)> {
    let letters: Vec<char> = text.chars().filter(|c| c.is_alphabetic()).collect();
    if letters.len() < 8 {
        return None;
    }
    let mut scripts: Vec<(&'static str, usize)> = Vec::new();
    for c in &letters {
        if let Some(s) = script_of(*c) {
            match scripts.iter_mut().find(|(n, _)| n == &s) {
                Some(slot) => slot.1 += 1,
                None => scripts.push((s, 1)),
            }
        }
    }
    if let Some((code, count)) = scripts.iter().max_by_key(|(_, n)| *n).copied() {
        if count * 2 > letters.len() {
            // Le kana prime sur les caractères chinois : un texte japonais mêle les deux.
            let code = if scripts.iter().any(|(s, _)| *s == "ja") && code == "zh-CN" { "ja" } else { code };
            return Some((code, (count * 100 / letters.len()) as u32));
        }
    }
    let lower = text.to_lowercase();
    let words: Vec<&str> = lower.split(|c: char| !c.is_alphabetic()).filter(|w| !w.is_empty()).collect();
    if words.len() < 3 {
        return None;
    }
    let mut scores: Vec<(&'static str, usize)> = WORDS
        .iter()
        .map(|(code, list)| (*code, words.iter().filter(|w| list.contains(w)).count()))
        .collect();
    scores.sort_by_key(|s| std::cmp::Reverse(s.1));
    let (best, second) = (scores[0], scores[1]);
    if best.1 == 0 || best.1 == second.1 {
        return None;
    }
    let confidence = (best.1 * 100 / (best.1 + second.1 + 1)).min(99) as u32;
    Some((best.0, confidence))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latin_languages_are_told_apart() {
        assert_eq!(detect("Bonjour, je voudrais savoir où est la gare pour aller dans le centre.").unwrap().0, "fr");
        assert_eq!(detect("The weather is nice and we are going to the beach with you.").unwrap().0, "en");
        assert_eq!(detect("El gato está en la casa y no quiere salir por la lluvia.").unwrap().0, "es");
        assert_eq!(detect("Ich habe das Buch nicht gelesen und er ist mit dem Auto gefahren.").unwrap().0, "de");
    }

    #[test]
    fn scripts_are_recognised_and_short_texts_refused() {
        assert_eq!(detect("Привет, как твои дела сегодня?").unwrap().0, "ru");
        assert_eq!(detect("これは日本語の文章です、漢字とひらがなを含みます。").unwrap().0, "ja");
        assert_eq!(detect("这是一个中文句子，用来测试语言检测功能。").unwrap().0, "zh-CN");
        assert_eq!(detect("안녕하세요 여러분 반갑습니다 오늘 날씨가 좋네요").unwrap().0, "ko");
        assert!(detect("ok").is_none());
        assert!(detect("xyzzy plugh qwerty zork").is_none());
    }
}
