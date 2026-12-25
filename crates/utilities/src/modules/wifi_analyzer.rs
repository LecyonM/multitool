//! « Analyseur Wi-Fi » : liste les réseaux Wi-Fi visibles (nom, force du signal, canal, bande, sécurité, norme),
//! repère celui auquel on est connecté, mesure l'encombrement de chaque canal et conseille le canal le moins chargé.
//!
//! Sources, selon le système (lecture seule, aucun droit particulier) :
//! - Linux : `nmcli` (NetworkManager) ;
//! - Windows : `netsh wlan show networks mode=bssid` (libellés anglais ou français) ;
//! - macOS : l'outil `airport` quand il existe (retiré des versions récentes de macOS).
//!
//! L'analyse (lecture des sorties, encombrement, conseil) est indépendante du système et testée sur des
//! sorties écrites à la main ; l'appel réel aux commandes n'a pu être vérifié que sous Linux sans carte Wi-Fi.

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{command_text, Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};

/// Enregistre l'utilitaire dans le registre.
pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(WifiAnalyzer));
}

/// Utilitaire « Analyseur Wi-Fi ».
pub struct WifiAnalyzer;

/// Un point d'accès vu par la carte Wi-Fi.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Network {
    /// Nom du réseau (vide s'il est masqué).
    pub ssid: String,
    /// Adresse MAC du point d'accès.
    pub bssid: String,
    /// Force du signal, de 0 à 100 %.
    pub signal: u32,
    /// Numéro de canal (0 si inconnu).
    pub channel: u32,
    /// Fréquence en MHz (0 si inconnue).
    pub frequency: u32,
    /// Sécurité annoncée (« WPA2 », « WPA3 », « Ouvert »…).
    pub security: String,
    /// Norme radio (« 802.11n »…), vide si inconnue.
    pub standard: String,
    /// Vrai pour le réseau auquel la machine est connectée.
    pub connected: bool,
}

/// Bandes de fréquences du Wi-Fi.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Band {
    /// 2,4 GHz : portée longue, mais seulement 3 canaux qui ne se chevauchent pas.
    Ghz24,
    /// 5 GHz.
    Ghz5,
    /// 6 GHz (Wi-Fi 6E / 7).
    Ghz6,
}

impl Band {
    /// Libellé affiché.
    pub fn label(self) -> &'static str {
        match self {
            Band::Ghz24 => tr("2,4 GHz", "2.4 GHz"),
            Band::Ghz5 => "5 GHz",
            Band::Ghz6 => "6 GHz",
        }
    }
}

/// Fréquence (MHz) correspondant à un canal d'une bande, ou l'inverse : renvoie la bande d'un réseau.
/// Utilise la fréquence si elle est connue, sinon le numéro de canal (les canaux 1 à 14 sont en 2,4 GHz).
pub fn band_of(network: &Network) -> Band {
    match network.frequency {
        0 => {
            if network.channel <= 14 {
                Band::Ghz24
            } else {
                Band::Ghz5
            }
        }
        f if f < 3000 => Band::Ghz24,
        f if f < 5900 => Band::Ghz5,
        _ => Band::Ghz6,
    }
}

/// Numéro de canal déduit d'une fréquence en MHz (0 si hors des bandes connues).
pub fn channel_of_frequency(mhz: u32) -> u32 {
    match mhz {
        2412..=2472 => (mhz - 2407) / 5,
        2484 => 14,
        5000..=5895 => (mhz - 5000) / 5,
        5955..=7115 => (mhz - 5950) / 5,
        _ => 0,
    }
}

/// Complète le canal à partir de la fréquence (ou l'inverse) quand une seule des deux est connue.
fn complete(network: &mut Network) {
    if network.channel == 0 && network.frequency > 0 {
        network.channel = channel_of_frequency(network.frequency);
    }
}

/// Coupe une ligne « terse » de `nmcli` sur les `:` non protégés (`\:` désigne un deux-points littéral,
/// par exemple dans l'adresse MAC).
fn split_nmcli(line: &str) -> Vec<String> {
    let mut fields = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    fields.last_mut().expect("au moins un champ").push(next);
                }
            }
            ':' => fields.push(String::new()),
            other => fields.last_mut().expect("au moins un champ").push(other),
        }
    }
    fields
}

/// Lit la sortie de `nmcli -t -f IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY dev wifi list`.
pub fn parse_nmcli(text: &str) -> Vec<Network> {
    text.lines()
        .filter_map(|line| {
            let f = split_nmcli(line);
            if f.len() < 7 {
                return None;
            }
            let mut network = Network {
                connected: f[0].trim() == "*",
                ssid: f[1].trim().to_string(),
                bssid: f[2].trim().to_lowercase(),
                channel: f[3].trim().parse().unwrap_or(0),
                frequency: f[4].trim().trim_end_matches("MHz").trim().parse().unwrap_or(0),
                signal: f[5].trim().parse().unwrap_or(0),
                security: match f[6].trim() {
                    "" | "--" => "Ouvert".to_string(),
                    other => other.to_string(),
                },
                standard: String::new(),
            };
            complete(&mut network);
            (!network.bssid.is_empty()).then_some(network)
        })
        .collect()
}

/// Valeur d'une ligne « Clé : valeur » (en coupant sur le premier deux-points entouré d'espaces ou suivi d'un espace).
fn after_colon(line: &str) -> &str {
    line.split_once(':').map_or("", |(_, value)| value.trim())
}

/// Lit la sortie de `netsh wlan show networks mode=bssid` (libellés anglais ou français).
pub fn parse_netsh(text: &str) -> Vec<Network> {
    let mut networks = Vec::new();
    let mut ssid = String::new();
    let mut security = String::new();
    let mut current: Option<Network> = None;
    for raw in text.lines() {
        let line = raw.trim();
        let lower = line.to_lowercase();
        let key = lower.split(':').next().unwrap_or("").trim().to_string();
        if key.starts_with("ssid") && !key.starts_with("bssid") {
            networks.extend(current.take());
            ssid = after_colon(line).to_string();
            security.clear();
        } else if key.starts_with("authentification") || key.starts_with("authentication") {
            security = after_colon(line).replace("-Personal", "").replace("-Personnel", "");
        } else if key.starts_with("bssid") {
            networks.extend(current.take());
            current = Some(Network {
                ssid: ssid.clone(),
                bssid: line.split_once(':').map_or(String::new(), |(_, v)| v.trim().to_lowercase()),
                security: if security.is_empty() || security.eq_ignore_ascii_case("open") || security.eq_ignore_ascii_case("ouvert") {
                    "Ouvert".to_string()
                } else {
                    security.clone()
                },
                ..Network::default()
            });
        } else if let Some(n) = current.as_mut() {
            if key == "signal" {
                n.signal = after_colon(line).trim_end_matches('%').trim().parse().unwrap_or(0);
            } else if key == "canal" || key == "channel" {
                n.channel = after_colon(line).parse().unwrap_or(0);
            } else if key == "type de radio" || key == "radio type" {
                n.standard = after_colon(line).to_string();
            } else if key == "bande" || key == "band" {
                n.frequency = if after_colon(line).starts_with('5') {
                    5180
                } else if after_colon(line).starts_with('6') {
                    5955
                } else {
                    2412
                };
            }
        }
    }
    networks.extend(current.take());
    networks
}

/// Lit la sortie de `airport -s` (macOS) : les colonnes sont alignées, le BSSID sert de repère.
pub fn parse_airport(text: &str) -> Vec<Network> {
    text.lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let position = tokens.iter().position(|t| t.len() == 17 && t.matches(':').count() == 5)?;
            let rssi: i32 = tokens.get(position + 1)?.parse().ok()?;
            let channel: u32 = tokens.get(position + 2)?.split(',').next()?.parse().ok()?;
            let security = tokens[position + 5..].join(" ");
            Some(Network {
                ssid: tokens[..position].join(" "),
                bssid: tokens[position].to_lowercase(),
                // RSSI (dBm) ramené à 0–100 % : -30 dBm = 100 %, -90 dBm = 0 %.
                signal: ((rssi + 90) * 100 / 60).clamp(0, 100) as u32,
                channel,
                frequency: 0,
                security: if security == "NONE" { "Ouvert".into() } else { security },
                standard: String::new(),
                connected: false,
            })
        })
        .collect()
}

/// Puissance approximative en dBm d'un signal en pourcentage (même échelle que Windows : 100 % = -50 dBm, 0 % = -100 dBm).
pub fn dbm(signal: u32) -> i32 {
    -100 + (signal.min(100) / 2) as i32
}

/// Sécurité à afficher : « Ouvert » est la clé interne d'un réseau sans mot de passe, les autres valeurs viennent du système.
fn security_label(security: &str) -> String {
    if security == "Ouvert" { tr("Ouvert", "Open").to_string() } else { security.to_string() }
}

/// Qualité en mots d'un signal en pourcentage.
pub fn quality(signal: u32) -> &'static str {
    match signal {
        75.. => tr("Excellent", "Excellent"),
        55..=74 => tr("Bon", "Good"),
        35..=54 => tr("Moyen", "Fair"),
        _ => tr("Faible", "Weak"),
    }
}

/// Encombrement d'un canal : somme des signaux (en %) des réseaux qui l'utilisent ou le chevauchent.
/// En 2,4 GHz, des canaux distants de moins de 5 numéros se gênent ; ailleurs, seul le même canal compte.
pub fn congestion(networks: &[Network], band: Band, channel: u32) -> u32 {
    networks
        .iter()
        .filter(|n| band_of(n) == band)
        .filter(|n| match band {
            Band::Ghz24 => n.channel.abs_diff(channel) < 5,
            _ => n.channel == channel,
        })
        .map(|n| n.signal)
        .sum()
}

/// Canaux conseillés : 1, 6, 11 en 2,4 GHz ; 36 à 48 en 5 GHz (sans radar) ; 1, 5, 9, 13 en 6 GHz.
fn candidate_channels(band: Band) -> &'static [u32] {
    match band {
        Band::Ghz24 => &[1, 6, 11],
        Band::Ghz5 => &[36, 40, 44, 48],
        Band::Ghz6 => &[1, 5, 9, 13],
    }
}

/// Canal le moins encombré d'une bande, avec son encombrement. `None` si aucun réseau n'est vu dans cette bande.
pub fn best_channel(networks: &[Network], band: Band) -> Option<(u32, u32)> {
    if !networks.iter().any(|n| band_of(n) == band) {
        return None;
    }
    candidate_channels(band).iter().map(|&c| (c, congestion(networks, band, c))).min_by_key(|&(c, load)| (load, c))
}

/// Mise en forme du résultat (indépendante du système).
pub fn report(mut networks: Vec<Network>) -> Output {
    networks.sort_by(|a, b| b.connected.cmp(&a.connected).then(b.signal.cmp(&a.signal)));
    // La colonne « Norme » n'apparaît que si le système la fournit (ce n'est pas le cas de nmcli).
    let with_standard = networks.iter().any(|n| !n.standard.is_empty());
    let mut columns = vec![tr("Réseau", "Network"), tr("Signal", "Signal"), tr("Qualité", "Quality"), tr("Canal", "Channel"), tr("Bande", "Band"), tr("Sécurité", "Security"), tr("Norme", "Standard"), tr("Adresse (BSSID)", "Address (BSSID)")];
    if !with_standard {
        columns.remove(6);
    }
    let mut grid = Grid::new(&columns);
    for n in &networks {
        let mut cells = vec![
            format!("{}{}", if n.connected { "▶ " } else { "" }, if n.ssid.is_empty() { tr("(masqué)", "(hidden)") } else { &n.ssid }),
            format!("{} % ({} dBm)", n.signal, dbm(n.signal)),
            quality(n.signal).to_string(),
            if n.channel == 0 { "?".into() } else { n.channel.to_string() },
            band_of(n).label().to_string(),
            security_label(&n.security),
            n.standard.clone(),
            n.bssid.clone(),
        ];
        if !with_standard {
            cells.remove(6);
        }
        grid.push(cells);
    }
    let mut rows: Vec<(String, String)> = vec![(tr("Réseaux visibles", "Visible networks").into(), networks.len().to_string())];
    if let Some(me) = networks.iter().find(|n| n.connected) {
        rows.push((tr("Connecté à", "Connected to").into(), tf!("{} — {} %, canal {} ({})", "{} — {} %, channel {} ({})", me.ssid, me.signal, me.channel, band_of(me).label())));
        let load = congestion(&networks, band_of(me), me.channel).saturating_sub(me.signal);
        rows.push((tr("Encombrement de mon canal", "Congestion of my channel").into(), tf!("{load} (autres réseaux ; moins de 60 = confortable)", "{load} (other networks; under 60 = comfortable)")));
    }
    for band in [Band::Ghz24, Band::Ghz5, Band::Ghz6] {
        if let Some((channel, load)) = best_channel(&networks, band) {
            rows.push((tf!("Canal conseillé en {}", "Recommended channel in {}", band.label()), tf!("{channel} (encombrement {load})", "{channel} (congestion {load})")));
        }
    }
    let open = networks.iter().filter(|n| n.security == "Ouvert" && !n.ssid.is_empty()).count();
    if open > 0 {
        rows.push((tr("Réseaux ouverts à proximité", "Open networks nearby").into(), tf!("{open} (sans mot de passe : à éviter pour des données sensibles)", "{open} (no password: avoid for sensitive data)")));
    }
    Output::table(rows).with_grid(grid).with_text(
        tr("Le signal est exprimé en pourcentage (le système n'indique pas toujours les dBm : l'équivalent est estimé). \
         En 2,4 GHz, seuls les canaux 1, 6 et 11 ne se chevauchent pas : choisissez-en un peu utilisé dans la configuration de votre box. \
         Un signal sous 35 % entraîne des coupures et un débit faible : rapprochez-vous du point d'accès ou ajoutez un répéteur.", "The signal is expressed as a percentage (the system does not always report dBm: the equivalent is estimated). In 2.4 GHz, only channels 1, 6 and 11 do not overlap: pick a little-used one in your router's settings. A signal below 35 % causes dropouts and low speed: move closer to the access point or add a repeater."),
    )
}

impl Utility for WifiAnalyzer {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "wifi_analyzer",
            tr("Analyseur Wi-Fi", "Wi-Fi analyzer"),
            tr("Liste les réseaux Wi-Fi à proximité (signal, canal, bande, sécurité), repère le vôtre, mesure l'encombrement des canaux et conseille le moins chargé.", "Lists the nearby Wi-Fi networks (signal, channel, band, security), spots yours, measures channel congestion and recommends the least loaded one."),
            tr("Réseau", "Network"),
        ).watchable()
        .order(25)
    }

    fn fields(&self) -> Vec<Field> {
        Vec::new()
    }

    fn run(&self, _input: &Input) -> Result<Output, UtilityError> {
        let networks = scan()?;
        if networks.is_empty() {
            return Err(UtilityError::Failed(tr("Aucun réseau Wi-Fi détecté : la carte est peut-être éteinte, absente ou en mode avion.", "No Wi-Fi network detected: the adapter may be turned off, missing or in airplane mode.").into()));
        }
        Ok(report(networks))
    }
}

/// Interroge le système (voir l'en-tête du module).
fn scan() -> Result<Vec<Network>, UtilityError> {
    let missing = || UtilityError::Failed(tr("Cet outil ne peut pas lire le Wi-Fi sur ce système (commande introuvable).", "This tool cannot read Wi-Fi on this system (command not found).").into());
    if cfg!(target_os = "windows") {
        let text = command_text("netsh", &["wlan", "show", "networks", "mode=bssid"]).ok_or_else(missing)?;
        return Ok(parse_netsh(&text));
    }
    if cfg!(target_os = "macos") {
        let airport = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport";
        let text = command_text(airport, &["-s"]).ok_or_else(|| {
            UtilityError::Failed(tr("macOS récent ne fournit plus l'outil de balayage Wi-Fi utilisé ici : l'analyse n'est pas disponible sur ce système.", "Recent macOS no longer provides the Wi-Fi scanning tool used here: the analysis is not available on this system.").into())
        })?;
        return Ok(parse_airport(&text));
    }
    let text = command_text("nmcli", &["-t", "-f", "IN-USE,SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list"]).ok_or_else(missing)?;
    Ok(parse_nmcli(&text))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NMCLI: &str = "*:MaBox:AA\\:BB\\:CC\\:DD\\:EE\\:01:6:2437 MHz:82:WPA2\n\
                         :Voisin:11\\:22\\:33\\:44\\:55\\:66:6:2437 MHz:60:WPA2 WPA3\n\
                         :Voisin2:11\\:22\\:33\\:44\\:55\\:77:5:2432 MHz:40:WPA2\n\
                         :MaBox-5G:AA\\:BB\\:CC\\:DD\\:EE\\:02:36:5180 MHz:70:WPA3\n\
                         :Café:00\\:00\\:00\\:00\\:00\\:09:11:2462 MHz:30:--\n";

    #[test]
    fn nmcli_output_is_read_with_escaped_colons() {
        let n = parse_nmcli(NMCLI);
        assert_eq!(n.len(), 5);
        assert!(n[0].connected && n[0].ssid == "MaBox" && n[0].bssid == "aa:bb:cc:dd:ee:01");
        assert_eq!((n[0].channel, n[0].frequency, n[0].signal), (6, 2437, 82));
        assert_eq!(n[3].security, "WPA3");
        assert_eq!(n[4].security, "Ouvert");
        assert_eq!(band_of(&n[3]), Band::Ghz5);
    }

    const NETSH_FR: &str = "Nom de l'interface : Wi-Fi\n\nSSID 1 : Livebox-1234\n    Type de réseau            : Infrastructure\n    Authentification          : WPA2-Personnel\n    Chiffrement               : CCMP\n    BSSID 1                   : aa:bb:cc:dd:ee:01\n         Signal               : 90%\n         Type de radio        : 802.11ax\n         Bande                : 5 GHz\n         Canal                : 44\n    BSSID 2                   : aa:bb:cc:dd:ee:02\n         Signal               : 50%\n         Type de radio        : 802.11n\n         Bande                : 2,4 GHz\n         Canal                : 1\nSSID 2 : Ouvert-Cafe\n    Authentification          : Ouvert\n    BSSID 1                   : 00:11:22:33:44:55\n         Signal               : 20%\n         Canal                : 11\n";

    #[test]
    fn netsh_french_output_is_read_per_access_point() {
        let n = parse_netsh(NETSH_FR);
        assert_eq!(n.len(), 3);
        assert_eq!((n[0].ssid.as_str(), n[0].signal, n[0].channel), ("Livebox-1234", 90, 44));
        assert_eq!(n[0].security, "WPA2");
        assert_eq!(band_of(&n[0]), Band::Ghz5);
        assert_eq!(n[0].standard, "802.11ax");
        assert_eq!(band_of(&n[1]), Band::Ghz24);
        assert_eq!(n[2].security, "Ouvert");
        assert_eq!(n[2].bssid, "00:11:22:33:44:55");
    }

    #[test]
    fn netsh_english_labels_are_understood() {
        let text = "SSID 1 : Home\n    Authentication : WPA3-Personal\n    BSSID 1 : aa:aa:aa:aa:aa:aa\n         Signal : 71%\n         Radio type : 802.11ac\n         Band : 5 GHz\n         Channel : 149\n";
        let n = parse_netsh(text);
        assert_eq!((n[0].security.as_str(), n[0].signal, n[0].channel, n[0].standard.as_str()), ("WPA3", 71, 149, "802.11ac"));
    }

    #[test]
    fn airport_columns_are_read_around_the_bssid() {
        let text = "                            SSID BSSID             RSSI CHANNEL HT CC SECURITY (auth/unicast/group)\n                         Mon Wifi aa:bb:cc:dd:ee:ff -45  6       Y  FR WPA2(PSK/AES/AES)\n                            Cafe 00:11:22:33:44:55 -85  36,+1   Y  FR NONE\n";
        let n = parse_airport(text);
        assert_eq!(n.len(), 2);
        assert_eq!((n[0].ssid.as_str(), n[0].channel, n[0].signal), ("Mon Wifi", 6, 75));
        assert_eq!((n[1].channel, n[1].signal, n[1].security.as_str()), (36, 8, "Ouvert"));
    }

    #[test]
    fn frequencies_map_to_channels() {
        assert_eq!(channel_of_frequency(2412), 1);
        assert_eq!(channel_of_frequency(2462), 11);
        assert_eq!(channel_of_frequency(2484), 14);
        assert_eq!(channel_of_frequency(5180), 36);
        assert_eq!(channel_of_frequency(5955), 1);
        assert_eq!(channel_of_frequency(100), 0);
    }

    #[test]
    fn congestion_counts_overlapping_channels_in_24_ghz_only() {
        let n = parse_nmcli(NMCLI);
        // Canal 6 : voisins sur 6, 6 et 5 (chevauchement) + le mien (82) + 11 ne gêne pas (écart 5).
        assert_eq!(congestion(&n, Band::Ghz24, 6), 82 + 60 + 40);
        assert_eq!(congestion(&n, Band::Ghz24, 11), 30);
        assert_eq!(congestion(&n, Band::Ghz5, 36), 70);
        assert_eq!(congestion(&n, Band::Ghz5, 40), 0);
    }

    #[test]
    fn the_least_busy_standard_channel_is_advised() {
        let n = parse_nmcli(NMCLI);
        // Canal 1 : chevauche 5 et 6 (écart < 5) = 40 + 60 + 82 ; canal 11 : seulement « Café » (30).
        assert_eq!(best_channel(&n, Band::Ghz24), Some((11, 30)));
        assert_eq!(best_channel(&n, Band::Ghz5), Some((40, 0)));
        assert_eq!(best_channel(&n, Band::Ghz6), None);
    }

    #[test]
    fn the_report_names_my_network_and_warns_about_open_ones() {
        let out = report(parse_nmcli(NMCLI));
        let value = |label: &str| out.table.iter().find(|e| e.label == label).map(|e| e.value.clone()).unwrap_or_default();
        assert_eq!(value("Réseaux visibles"), "5");
        assert!(value("Connecté à").starts_with("MaBox — 82 %, canal 6 (2,4 GHz)"));
        assert_eq!(value("Canal conseillé en 2,4 GHz"), "11 (encombrement 30)");
        assert!(value("Réseaux ouverts à proximité").starts_with('1'));
        let grid = out.grid.unwrap();
        assert!(grid.rows[0][0].starts_with("▶ MaBox"), "le réseau connecté vient en premier");
        assert_eq!(grid.rows.len(), 5);
        assert!(!grid.columns.contains(&"Norme".to_string()), "nmcli ne donne pas la norme");
        let with_standard = report(parse_netsh(NETSH_FR)).grid.unwrap();
        assert!(with_standard.columns.contains(&"Norme".to_string()));
        assert_eq!(with_standard.rows[0].len(), with_standard.columns.len());
    }

    #[test]
    fn signal_quality_has_four_levels() {
        assert_eq!([90, 60, 40, 10].map(quality), ["Excellent", "Bon", "Moyen", "Faible"]);
        assert_eq!(dbm(100), -50);
        assert_eq!(dbm(0), -100);
    }

    #[test]
    fn security_and_quality_follow_the_language() {
        multitool_core::with_lang(multitool_core::Lang::En, || {
            assert_eq!(security_label("Ouvert"), "Open");
            assert_eq!(security_label("WPA2-Personnel"), "WPA2-Personnel");
            assert_eq!([90, 60, 40, 10].map(quality), ["Excellent", "Good", "Fair", "Weak"]);
            assert_eq!(Band::Ghz24.label(), "2.4 GHz");
        });
        assert_eq!(security_label("Ouvert"), "Ouvert");
    }

}
