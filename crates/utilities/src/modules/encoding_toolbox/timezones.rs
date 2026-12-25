//! Conversion d'une date et d'une heure entre fuseaux horaires (base IANA intégrée : heure d'été comprise, sans rien demander au système).
//!
//! Saisie : `[date] [heure] [fuseau source] [→ fuseaux à afficher]`, par exemple « 2026-12-25 14:30 Paris → Tokyo New York ».
//! Sans date, on prend aujourd'hui ; sans heure, minuit ; sans fuseau, UTC ; sans « → », une liste de villes courantes.

use multitool_core::i18n::tr;
use multitool_core::tf;
use jiff::civil::{Date, DateTime, Time};
use jiff::tz::{AmbiguousOffset, Offset, TimeZone};
use jiff::{Timestamp, Zoned};
use multitool_core::Output;

/// Fuseaux affichés quand l'utilisateur n'en demande pas.
const DEFAULT_ZONES: [&str; 8] = [
    "UTC",
    "Europe/Paris",
    "Europe/London",
    "America/New_York",
    "America/Los_Angeles",
    "Asia/Tokyo",
    "Australia/Sydney",
    "Asia/Kolkata",
];

/// Noms usuels (sans accents, en minuscules) vers leur identifiant IANA.
const ALIASES: &[(&str, &str)] = &[
    ("paris", "Europe/Paris"),
    ("france", "Europe/Paris"),
    ("londres", "Europe/London"),
    ("london", "Europe/London"),
    ("berlin", "Europe/Berlin"),
    ("madrid", "Europe/Madrid"),
    ("rome", "Europe/Rome"),
    ("bruxelles", "Europe/Brussels"),
    ("brussels", "Europe/Brussels"),
    ("amsterdam", "Europe/Amsterdam"),
    ("zurich", "Europe/Zurich"),
    ("geneve", "Europe/Zurich"),
    ("geneva", "Europe/Zurich"),
    ("lisbonne", "Europe/Lisbon"),
    ("lisbon", "Europe/Lisbon"),
    ("athenes", "Europe/Athens"),
    ("athens", "Europe/Athens"),
    ("istanbul", "Europe/Istanbul"),
    ("moscou", "Europe/Moscow"),
    ("moscow", "Europe/Moscow"),
    ("le caire", "Africa/Cairo"),
    ("caire", "Africa/Cairo"),
    ("cairo", "Africa/Cairo"),
    ("johannesburg", "Africa/Johannesburg"),
    ("casablanca", "Africa/Casablanca"),
    ("alger", "Africa/Algiers"),
    ("algiers", "Africa/Algiers"),
    ("tunis", "Africa/Tunis"),
    ("dakar", "Africa/Dakar"),
    ("new york", "America/New_York"),
    ("newyork", "America/New_York"),
    ("washington", "America/New_York"),
    ("chicago", "America/Chicago"),
    ("denver", "America/Denver"),
    ("los angeles", "America/Los_Angeles"),
    ("san francisco", "America/Los_Angeles"),
    ("montreal", "America/Toronto"),
    ("toronto", "America/Toronto"),
    ("vancouver", "America/Vancouver"),
    ("mexico", "America/Mexico_City"),
    ("sao paulo", "America/Sao_Paulo"),
    ("buenos aires", "America/Argentina/Buenos_Aires"),
    ("tokyo", "Asia/Tokyo"),
    ("seoul", "Asia/Seoul"),
    ("pekin", "Asia/Shanghai"),
    ("beijing", "Asia/Shanghai"),
    ("shanghai", "Asia/Shanghai"),
    ("hong kong", "Asia/Hong_Kong"),
    ("singapour", "Asia/Singapore"),
    ("singapore", "Asia/Singapore"),
    ("bangkok", "Asia/Bangkok"),
    ("dubai", "Asia/Dubai"),
    ("delhi", "Asia/Kolkata"),
    ("mumbai", "Asia/Kolkata"),
    ("kolkata", "Asia/Kolkata"),
    ("sydney", "Australia/Sydney"),
    ("melbourne", "Australia/Melbourne"),
    ("auckland", "Pacific/Auckland"),
    ("tahiti", "Pacific/Tahiti"),
    ("noumea", "Pacific/Noumea"),
    ("reunion", "Indian/Reunion"),
    ("martinique", "America/Martinique"),
    ("utc", "UTC"),
    ("gmt", "UTC"),
    ("z", "UTC"),
];

fn days() -> [&'static str; 7] {
    [tr("lun.", "Mon"), tr("mar.", "Tue"), tr("mer.", "Wed"), tr("jeu.", "Thu"), tr("ven.", "Fri"), tr("sam.", "Sat"), tr("dim.", "Sun")]
}

fn months() -> [&'static str; 12] {
    [
        tr("janv.", "Jan"),
        tr("févr.", "Feb"),
        tr("mars", "Mar"),
        tr("avr.", "Apr"),
        tr("mai", "May"),
        tr("juin", "Jun"),
        tr("juil.", "Jul"),
        tr("août", "Aug"),
        tr("sept.", "Sep"),
        tr("oct.", "Oct"),
        tr("nov.", "Nov"),
        tr("déc.", "Dec"),
    ]
}

/// Minuscules sans accents ni tirets, pour comparer les noms de villes.
fn simplify(text: &str) -> String {
    text.trim()
        .to_lowercase()
        .chars()
        .map(|c| match c {
            'é' | 'è' | 'ê' | 'ë' => 'e',
            'à' | 'â' | 'ä' => 'a',
            'î' | 'ï' => 'i',
            'ô' | 'ö' => 'o',
            'ù' | 'û' | 'ü' => 'u',
            'ç' => 'c',
            '_' | '-' => ' ',
            other => other,
        })
        .collect::<String>()
}

/// Décalage fixe écrit « UTC+2 », « GMT-5:30 », « +02:00 » (en secondes), ou `None` si ce n'en est pas un.
fn fixed_offset(text: &str) -> Option<Result<i32, String>> {
    let upper = text.trim().to_uppercase();
    let rest = upper.strip_prefix("UTC").or_else(|| upper.strip_prefix("GMT")).unwrap_or(&upper);
    let sign = match rest.chars().next()? {
        '+' => 1,
        '-' | '−' => -1,
        _ => return None,
    };
    let body = &rest[rest.chars().next()?.len_utf8()..];
    let (hours, minutes) = body.split_once(':').unwrap_or((body, "0"));
    let (Ok(h), Ok(m)) = (hours.parse::<i32>(), minutes.parse::<i32>()) else {
        return Some(Err(tf!("Décalage « {text} » illisible : écrivez par exemple « UTC+2 » ou « +05:30 ».", "Offset “{text}” unreadable: write for example “UTC+2” or “+05:30”.")));
    };
    if h > 14 || m > 59 {
        return Some(Err(tf!("Décalage « {text} » impossible (au plus ±14 h).", "Offset “{text}” impossible (±14 h at most).")));
    }
    Some(Ok(sign * (h * 3600 + m * 60)))
}

/// Fuseau désigné par l'utilisateur : nom usuel, identifiant IANA (`Europe/Paris`) ou décalage fixe.
pub fn zone(text: &str) -> Result<TimeZone, String> {
    if let Some(offset) = fixed_offset(text) {
        let seconds = offset?;
        return Offset::from_seconds(seconds).map(TimeZone::fixed).map_err(|_| tf!("Décalage « {text} » impossible.", "Offset “{text}” impossible."));
    }
    let key = simplify(text);
    if let Some((_, iana)) = ALIASES.iter().find(|(alias, _)| *alias == key) {
        return TimeZone::get(iana).map_err(|e| tf!("Fuseau « {iana} » introuvable : {e}", "Time zone “{iana}” not found: {e}"));
    }
    TimeZone::get(text.trim()).map_err(|_| {
        tf!("Fuseau « {} » inconnu. Utilisez un nom de ville courant (Paris, Tokyo, New York…), un identifiant comme Europe/Paris, ou un décalage comme UTC+2.", "Unknown time zone “{}”. Use a common city name (Paris, Tokyo, New York…), an identifier such as Europe/Paris, or an offset such as UTC+2.", text.trim())
    })
}

/// Date reconnue en `AAAA-MM-JJ`, `JJ/MM/AAAA` ou `JJ-MM-AAAA`.
fn parse_date(token: &str) -> Option<Date> {
    let numbers = |sep: char| -> Option<Vec<i16>> { token.split(sep).map(|p| p.parse().ok()).collect() };
    if let Some(p) = numbers('-').filter(|p| p.len() == 3) {
        let (y, m, d) = if token.split('-').next()?.len() == 4 { (p[0], p[1], p[2]) } else { (p[2], p[1], p[0]) };
        return Date::new(y, m as i8, d as i8).ok();
    }
    let p = numbers('/').filter(|p| p.len() == 3)?;
    Date::new(p[2], p[1] as i8, p[0] as i8).ok()
}

/// Trois nombres séparés par « - » ou « / » : une date, valide ou non.
fn looks_like_date(token: &str) -> bool {
    [ '-', '/' ].iter().any(|&sep| {
        let parts: Vec<&str> = token.split(sep).collect();
        parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
    })
}

/// Heure reconnue en `HH:MM`, `HH:MM:SS` ou `14h30`.
fn parse_time(token: &str) -> Option<Time> {
    let normalized = token.to_lowercase().replace('h', ":");
    let normalized = normalized.trim_end_matches(':');
    let parts: Vec<i8> = normalized.split(':').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    match parts.as_slice() {
        [h, m] => Time::new(*h, *m, 0, 0).ok(),
        [h, m, s] => Time::new(*h, *m, *s, 0).ok(),
        [h] if token.to_lowercase().ends_with('h') => Time::new(*h, 0, 0, 0).ok(),
        _ => None,
    }
}

/// Demande analysée : instant de départ, fuseau d'origine, fuseaux à afficher, remarque éventuelle.
pub struct Request {
    pub start: Zoned,
    pub targets: Vec<(String, TimeZone)>,
    pub note: Option<String>,
}

/// Analyse la saisie ; `now` est l'instant présent (injecté pour les tests).
pub fn parse(text: &str, now: Timestamp) -> Result<Request, String> {
    let normalized = text.replace('→', "->");
    let (left, right) = match normalized.split_once("->") {
        Some((l, r)) => (l.trim().to_string(), r.trim().to_string()),
        None => (normalized.trim().to_string(), String::new()),
    };
    let mut tokens: Vec<&str> = left.split_whitespace().collect();
    if tokens.first().is_some_and(|t| matches!(simplify(t).as_str(), "maintenant" | "now")) {
        tokens.remove(0);
    }
    let mut date = None;
    let mut time = None;
    while let Some(token) = tokens.first() {
        if date.is_none() && looks_like_date(token) {
            date = Some(parse_date(token).ok_or_else(|| tf!("Date impossible : « {token} » (écrivez 2026-12-25 ou 25/12/2026).", "Impossible date: “{token}” (write 2026-12-25 or 25/12/2026)."))?);
        } else if time.is_none() && parse_time(token).is_some() {
            time = parse_time(token);
        } else {
            break;
        }
        tokens.remove(0);
    }
    let source = if tokens.is_empty() { TimeZone::UTC } else { zone(&tokens.join(" "))? };
    let mut note = None;
    let start = if date.is_none() && time.is_none() {
        now.to_zoned(source.clone())
    } else {
        let date = date.unwrap_or_else(|| now.to_zoned(source.clone()).date());
        let datetime = DateTime::from_parts(date, time.unwrap_or(Time::midnight()));
        let ambiguous = source.to_ambiguous_zoned(datetime);
        match ambiguous.offset() {
            AmbiguousOffset::Gap { .. } => note = Some(tr("Cette heure n'existe pas dans le fuseau d'origine (passage à l'heure d'été) : elle a été avancée d'une heure.", "This time does not exist in the origin time zone (switch to daylight saving time): it was moved forward by one hour.").to_string()),
            AmbiguousOffset::Fold { .. } => note = Some(tr("Cette heure existe deux fois dans le fuseau d'origine (retour à l'heure d'hiver) : la première occurrence est utilisée.", "This time exists twice in the origin time zone (return to standard time): the first occurrence is used.").to_string()),
            AmbiguousOffset::Unambiguous { .. } => {}
        }
        ambiguous.compatible().map_err(|e| tf!("Date impossible : {e}", "Impossible date: {e}"))?
    };
    let names: Vec<String> = if right.is_empty() {
        DEFAULT_ZONES.iter().map(|z| z.to_string()).collect()
    } else {
        // Les villes en deux mots (« New York ») sont reconnues en essayant d'abord les plus longues combinaisons.
        group_names(&right)
    };
    let mut targets = Vec::new();
    for name in names {
        targets.push((name.clone(), zone(&name)?));
    }
    if targets.len() > 20 {
        return Err(tr("20 fuseaux au plus à la fois.", "20 time zones at most at a time.").into());
    }
    Ok(Request { start, targets, note })
}

/// Découpe « Tokyo New York, Los Angeles UTC+2 » en noms de fuseaux, en regroupant les mots d'une même ville.
fn group_names(text: &str) -> Vec<String> {
    let mut names = Vec::new();
    for chunk in text.split(',') {
        let words: Vec<&str> = chunk.split_whitespace().collect();
        let mut i = 0;
        while i < words.len() {
            // Essaie 3 mots, puis 2, puis 1.
            let take = (1..=3.min(words.len() - i)).rev().find(|n| zone(&words[i..i + n].join(" ")).is_ok()).unwrap_or(1);
            names.push(words[i..i + take].join(" "));
            i += take;
        }
    }
    names
}

/// « UTC+5:30 » à partir d'un décalage en secondes.
fn offset_text(seconds: i32) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let abs = seconds.abs();
    let (h, m) = (abs / 3600, abs % 3600 / 60);
    if m == 0 { format!("UTC{sign}{h}") } else { format!("UTC{sign}{h}:{m:02}") }
}

/// « ven. 25 déc. 2026 14:30 » : jour de la semaine et mois en français.
fn date_text(z: &Zoned) -> String {
    let weekday = days()[z.weekday().to_monday_zero_offset() as usize];
    format!("{weekday} {} {} {} {:02}:{:02}", z.day(), months()[z.month() as usize - 1], z.year(), z.hour(), z.minute())
}

/// Phrase décrivant l'heure dans un fuseau : date, décalage, heure d'été, écart de jour avec la date d'origine.
fn describe(z: &Zoned, origin: &Zoned) -> String {
    let info = z.time_zone().to_offset_info(z.timestamp());
    let mut text = format!("{} ({}", date_text(z), offset_text(z.offset().seconds()));
    if info.dst().is_dst() {
        text.push_str(tr(", heure d'été", ", daylight saving time"));
    }
    text.push(')');
    let days = z.date().since((jiff::Unit::Day, origin.date())).map(|s| s.get_days()).unwrap_or(0);
    match days {
        0 => {}
        1 => text.push_str(tr("  → lendemain", "  → next day")),
        -1 => text.push_str(tr("  → veille", "  → previous day")),
        d if d > 0 => text.push_str(&tf!("  → +{d} jours", "  → +{d} days")),
        d => text.push_str(&tf!("  → {d} jours", "  → {d} days")),
    }
    text
}

/// Tableau « fuseau → date et heure » pour la demande.
pub fn output(request: &Request) -> Output {
    let origin = &request.start;
    let origin_name = origin.time_zone().iana_name().map(str::to_string).unwrap_or_else(|| offset_text(origin.offset().seconds()));
    let mut rows = vec![(tf!("Heure de départ ({origin_name})", "Start time ({origin_name})"), describe(origin, origin))];
    for (name, tz) in &request.targets {
        let converted = origin.with_time_zone(tz.clone());
        let label = tz.iana_name().map(str::to_string).unwrap_or_else(|| name.clone());
        rows.push((label, describe(&converted, origin)));
    }
    rows.push((tr("Horodatage Unix", "Unix timestamp").to_string(), origin.timestamp().as_second().to_string()));
    let mut output = Output::table(rows);
    if let Some(note) = &request.note {
        output = output.with_text(tf!("Attention : {note}", "Warning: {note}"));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Timestamp {
        "2026-12-25T10:00:00Z".parse().unwrap()
    }

    fn convert(text: &str) -> Result<Output, String> {
        parse(text, now()).map(|r| output(&r))
    }

    fn value(out: &Output, label: &str) -> String {
        out.table.iter().find(|e| e.label == label).unwrap_or_else(|| panic!("ligne « {label} » absente")).value.clone()
    }

    #[test]
    fn winter_conversion_between_cities() {
        let out = convert("2026-12-25 14:30 Paris -> Tokyo New York Londres").unwrap();
        assert_eq!(value(&out, "Heure de départ (Europe/Paris)"), "ven. 25 déc. 2026 14:30 (UTC+1)");
        assert_eq!(value(&out, "Asia/Tokyo"), "ven. 25 déc. 2026 22:30 (UTC+9)");
        assert_eq!(value(&out, "America/New_York"), "ven. 25 déc. 2026 08:30 (UTC-5)");
        assert_eq!(value(&out, "Europe/London"), "ven. 25 déc. 2026 13:30 (UTC+0)");
        assert_eq!(value(&out, "Horodatage Unix"), "1798205400");
    }

    #[test]
    fn summer_time_and_day_changes_are_reported() {
        let out = convert("2026-07-14 23:30 Paris → Sydney Los Angeles").unwrap();
        assert_eq!(value(&out, "Heure de départ (Europe/Paris)"), "mar. 14 juil. 2026 23:30 (UTC+2, heure d'été)");
        assert_eq!(value(&out, "Australia/Sydney"), "mer. 15 juil. 2026 07:30 (UTC+10)  → lendemain");
        assert_eq!(value(&out, "America/Los_Angeles"), "mar. 14 juil. 2026 14:30 (UTC-7, heure d'été)");
    }

    #[test]
    fn half_hour_zones_and_fixed_offsets() {
        let out = convert("2026-12-25 12:00 UTC -> Delhi UTC+2 -03:30").unwrap();
        assert_eq!(value(&out, "Asia/Kolkata"), "ven. 25 déc. 2026 17:30 (UTC+5:30)");
        assert_eq!(value(&out, "UTC+2"), "ven. 25 déc. 2026 14:00 (UTC+2)");
        assert_eq!(value(&out, "-03:30"), "ven. 25 déc. 2026 08:30 (UTC-3:30)");
        assert!(zone("UTC+15").is_err() && zone("UTC+x").is_err());
    }

    #[test]
    fn french_formats_defaults_and_now() {
        // JJ/MM/AAAA et 14h30 ; sans fuseau d'origine, UTC ; sans destination, les villes courantes.
        let out = convert("25/12/2026 14h30").unwrap();
        assert_eq!(value(&out, "Heure de départ (UTC)"), "ven. 25 déc. 2026 14:30 (UTC+0)");
        assert_eq!(out.table.len(), 1 + DEFAULT_ZONES.len() + 1);
        // Vide ou « maintenant » : l'instant présent.
        let now_out = convert("").unwrap();
        assert_eq!(value(&now_out, "Horodatage Unix"), "1798192800");
        assert_eq!(value(&convert("maintenant Paris -> Tokyo").unwrap(), "Asia/Tokyo"), "ven. 25 déc. 2026 19:00 (UTC+9)");
        // Heure seule : la date d'aujourd'hui dans le fuseau d'origine.
        assert_eq!(value(&convert("08:00 Tokyo -> Paris").unwrap(), "Europe/Paris"), "ven. 25 déc. 2026 00:00 (UTC+1)");
        assert_eq!(value(&convert("06:00 Tokyo -> Paris").unwrap(), "Europe/Paris"), "jeu. 24 déc. 2026 22:00 (UTC+1)  → veille");
    }

    #[test]
    fn daylight_saving_transitions_are_explained() {
        // 29 mars 2026 : à 2 h, Paris passe à 3 h (2 h 30 n'existe pas) ; 25 octobre : à 3 h, retour à 2 h (2 h 30 existe deux fois).
        let gap = parse("2026-03-29 02:30 Paris", now()).unwrap();
        assert!(gap.note.as_deref().is_some_and(|n| n.contains("n'existe pas")));
        assert_eq!(gap.start.hour(), 3);
        let fold = parse("2026-10-25 02:30 Paris", now()).unwrap();
        assert!(fold.note.as_deref().is_some_and(|n| n.contains("deux fois")));
        assert!(output(&fold).text.starts_with("Attention"));
        assert!(parse("2026-06-01 12:00 Paris", now()).unwrap().note.is_none());
    }

    #[test]
    fn unknown_zones_and_dates_are_refused_with_a_hint() {
        let err = convert("2026-12-25 14:30 Atlantide").unwrap_err();
        assert!(err.contains("inconnu") && err.contains("Europe/Paris"), "{err}");
        assert!(convert("2026-12-25 14:30 Paris -> Narnia").is_err());
        assert!(convert("2026-02-30 10:00 Paris").unwrap_err().contains("Date impossible"));
        assert!(convert("32/12/2026 10:00").unwrap_err().contains("Date impossible"));
        assert!(zone("Europe/Paris").is_ok() && zone("  new-york ").is_ok() && zone("GENÈVE").is_ok());
    }
}
