//! Dates des journaux : lecture de `10/Oct/2000:13:55:36 -0700` (Apache, nginx) et calendrier sans bibliothèque.

/// Jours écoulés depuis le 1er janvier 1970 pour une date du calendrier grégorien (algorithme de Howard Hinnant).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse de `days_from_civil`.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

const MONTHS: [&[u8; 3]; 12] = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];

fn two(b: &[u8]) -> Option<u32> {
    (b.len() == 2 && b.iter().all(u8::is_ascii_digit)).then(|| (b[0] - b'0') as u32 * 10 + (b[1] - b'0') as u32)
}

/// Heure d'une ligne Apache ou nginx : renvoie (secondes depuis 1970 en UTC, décalage du fuseau en secondes).
pub fn parse_web_time(text: &[u8]) -> Option<(i64, i64)> {
    if text.len() != 26 || text[2] != b'/' || text[6] != b'/' || text[11] != b':' || text[14] != b':' || text[17] != b':' || text[20] != b' ' {
        return None;
    }
    let day = two(&text[0..2])?;
    let month = MONTHS.iter().position(|m| m.as_slice() == &text[3..6])? as u32 + 1;
    let year = std::str::from_utf8(&text[7..11]).ok()?.parse::<i64>().ok()?;
    let (hour, minute, second) = (two(&text[12..14])?, two(&text[15..17])?, two(&text[18..20])?);
    let sign = match text[21] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let (zone_h, zone_m) = (two(&text[22..24])?, two(&text[24..26])?);
    if day == 0 || day > 31 || hour > 23 || minute > 59 || second > 60 || zone_m > 59 || zone_h > 14 {
        return None;
    }
    let offset = sign * (zone_h as i64 * 3600 + zone_m as i64 * 60);
    let local = days_from_civil(year, month, day) * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64;
    Some((local - offset, offset))
}

/// « 2026-12-25 14:03:09 » pour des secondes locales depuis 1970.
pub fn format_local(local_seconds: i64) -> String {
    let (days, rest) = (local_seconds.div_euclid(86_400), local_seconds.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}", rest / 3600, rest % 3600 / 60, rest % 60)
}

/// « 2026-12-25, de 14 h à 15 h » pour un numéro d'heure local (secondes locales ÷ 3600).
pub fn hour_label(hour_index: i64) -> String {
    let (days, hour) = (hour_index.div_euclid(24), hour_index.rem_euclid(24));
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}, {hour} h")
}
