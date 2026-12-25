//! « Test de l'heure (NTP) » : compare l'horloge de cette machine à celle de serveurs de temps (protocole SNTP, UDP 123).
//! Une horloge qui dérive casse les certificats TLS, les codes à usage unique (2FA), les journaux et les connexions Kerberos.
//!
//! Méthode : on envoie un paquet de 48 octets contenant l'heure d'envoi (T1) ; le serveur répond avec l'heure de réception (T2) et
//! d'émission (T3) ; on note l'heure d'arrivée (T4). Écart d'horloge = ((T2 − T1) + (T3 − T4)) / 2, délai réseau = (T4 − T1) − (T3 − T2).

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use multitool_core::i18n::tr;
use multitool_core::i18n::LocalDecimal;
use multitool_core::{Field, Grid, Input, Output, Utility, UtilityError, UtilityInfo};

pub fn register(registry: &mut multitool_core::Registry) {
    registry.register(Box::new(NtpTest));
}

pub struct NtpTest;

/// Serveurs de temps interrogés par défaut (grands fournisseurs, joignables de partout).
const SERVERS: [&str; 4] = ["pool.ntp.org", "time.cloudflare.com", "time.google.com", "time.windows.com"];
/// Secondes entre 1900 (origine du temps NTP) et 1970 (origine du temps Unix).
const NTP_TO_UNIX: f64 = 2_208_988_800.0;
const TIMEOUT: Duration = Duration::from_secs(3);

impl Utility for NtpTest {
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "ntp_test",
            tr("Test de l'heure (NTP)", "Time test (NTP)"),
            tr("Compare l'horloge de cette machine à celle de serveurs de temps et dit de combien elle avance ou retarde : une horloge fausse casse les certificats, la double authentification et les journaux.", "Compares this machine's clock with time servers and tells you how far ahead or behind it is: a wrong clock breaks certificates, two-factor authentication and logs."),
            "Réseau",
        ).watchable()
        .order(55)
    }

    fn fields(&self) -> Vec<Field> {
        vec![Field::text("custom", tr("Autre serveur de temps", "Another time server"))
            .placeholder(tr("ex. ntp.exemple.fr ou 192.168.1.1", "e.g. ntp.example.com or 192.168.1.1"))
            .optional()]
    }

    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let mut names: Vec<String> = SERVERS.iter().map(ToString::to_string).collect();
        let custom = input.string("custom");
        let custom = custom.trim();
        if !custom.is_empty() {
            if custom.len() > 253 || !custom.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_')) {
                return Err(UtilityError::InvalidInput(tr("Saisissez un nom de serveur ou une adresse valide, par exemple pool.ntp.org.", "Enter a valid server name or address, for example pool.ntp.org.").into()));
            }
            names.insert(0, custom.to_string());
        }
        let results: Vec<Result<Sample, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = names.iter().map(|name| scope.spawn(move || ask(name, TIMEOUT))).collect();
            handles.into_iter().map(|h| h.join().unwrap_or_else(|_| Err(tr("erreur interne", "internal error").into()))).collect()
        });
        Ok(report(&names, &results))
    }
}

/// Résultat d'une interrogation réussie.
#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub address: SocketAddr,
    pub stratum: u8,
    /// Écart en secondes, calculé du point de vue de la machine : positif = le serveur est en avance (donc la machine retarde).
    pub offset: f64,
    pub delay: f64,
}

/// Interroge un serveur (adresse IPv4 de préférence) et mesure l'écart d'horloge.
pub fn ask(name: &str, timeout: Duration) -> Result<Sample, String> {
    let target = if name.contains(':') && name.parse::<SocketAddr>().is_ok() { name.to_string() } else { format!("{name}:123") };
    let addresses: Vec<SocketAddr> = target.to_socket_addrs().map_err(|_| tr("introuvable (nom inconnu ou pas de connexion)", "not found (unknown name or no connection)").to_string())?.collect();
    let address = addresses.iter().find(|a| a.is_ipv4()).or(addresses.first()).copied().ok_or(tr("aucune adresse", "no address"))?;
    let socket = UdpSocket::bind(if address.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| e.to_string())?;
    socket.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let t1 = unix_now();
    let packet = request(t1);
    socket.send_to(&packet, address).map_err(|e| e.to_string())?;
    let mut buffer = [0u8; 128];
    loop {
        let (length, from) = socket.recv_from(&mut buffer).map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => tr("pas de réponse (délai dépassé ou port 123 bloqué)", "no reply (timed out or port 123 blocked)").to_string(),
            _ => e.to_string(),
        })?;
        if from.ip() != address.ip() {
            continue;
        }
        let t4 = unix_now();
        return parse_reply(&buffer[..length], t1, t4).map(|(stratum, offset, delay)| Sample { address, stratum, offset, delay });
    }
}

/// Heure actuelle en secondes depuis 1970 (avec décimales).
fn unix_now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64())
}

/// Paquet client SNTP : version 4, mode 3 (client), heure d'envoi en « transmit timestamp ».
pub fn request(t1: f64) -> [u8; 48] {
    let mut packet = [0u8; 48];
    packet[0] = 0b00_100_011;
    packet[40..48].copy_from_slice(&to_ntp(t1));
    packet
}

/// Convertit une heure Unix en horodatage NTP de 8 octets (secondes depuis 1900 et fraction).
fn to_ntp(unix: f64) -> [u8; 8] {
    let ntp = unix + NTP_TO_UNIX;
    let seconds = ntp.trunc() as u32;
    let fraction = (ntp.fract() * 4_294_967_296.0) as u32;
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&seconds.to_be_bytes());
    out[4..].copy_from_slice(&fraction.to_be_bytes());
    out
}

/// Convertit un horodatage NTP de 8 octets en heure Unix.
fn from_ntp(bytes: &[u8]) -> f64 {
    let seconds = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let fraction = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    f64::from(seconds) + f64::from(fraction) / 4_294_967_296.0 - NTP_TO_UNIX
}

/// Lit une réponse : renvoie (strate, écart, délai). Refuse un paquet trop court, qui ne répond pas à notre requête, ou « kiss-o'-death ».
pub fn parse_reply(data: &[u8], t1: f64, t4: f64) -> Result<(u8, f64, f64), String> {
    if data.len() < 48 {
        return Err(tr("réponse trop courte", "reply too short").into());
    }
    let mode = data[0] & 0b111;
    let leap = data[0] >> 6;
    let stratum = data[1];
    if mode != 4 && mode != 5 {
        return Err(tr("ce n'est pas une réponse de serveur de temps", "this is not a time server reply").into());
    }
    if stratum == 0 {
        return Err(tr("le serveur refuse de répondre (limitation de débit)", "the server refuses to answer (rate limiting)").into());
    }
    if leap == 3 {
        return Err(tr("le serveur n'est pas synchronisé lui-même", "the server is not synchronized itself").into());
    }
    // L'« originate timestamp » rappelle notre T1 : une réponse à une autre requête est écartée.
    if (from_ntp(&data[24..32]) - t1).abs() > 1.0 {
        return Err(tr("réponse qui ne correspond pas à la requête", "reply that does not match the request").into());
    }
    let t2 = from_ntp(&data[32..40]);
    let t3 = from_ntp(&data[40..48]);
    Ok((stratum, ((t2 - t1) + (t3 - t4)) / 2.0, (t4 - t1) - (t3 - t2)))
}

/// « +0,12 s » / « −35 ms » : l'écart avec le signe, dans l'unité la plus lisible.
pub fn format_offset(seconds: f64) -> String {
    let sign = if seconds < 0.0 { "−" } else { "+" };
    let abs = seconds.abs();
    if abs < 1.0 {
        format!("{sign}{:.0} ms", abs * 1000.0)
    } else if abs < 120.0 {
        format!("{sign}{:.2} s", abs).local_decimal()
    } else {
        format!("{sign}{:.1} min", abs / 60.0).local_decimal()
    }
}

/// Jugement sur l'écart médian : < 0,1 s parfait ; < 1 s acceptable ; au-delà, problèmes à prévoir.
pub fn judge(offset: f64) -> &'static str {
    let abs = offset.abs();
    if abs < 0.1 {
        tr("horloge exacte", "exact clock")
    } else if abs < 1.0 {
        tr("écart faible, sans conséquence en général", "small offset, usually harmless")
    } else if abs < 30.0 {
        tr("écart gênant : les codes à usage unique (2FA) et Kerberos peuvent échouer", "annoying offset: one-time codes (2FA) and Kerberos may fail")
    } else {
        tr("horloge fausse : les certificats HTTPS, la 2FA et les journaux seront faussés, resynchronisez-la", "wrong clock: HTTPS certificates, 2FA and logs will be disrupted, resynchronize it")
    }
}

/// Médiane d'une liste de valeurs (la liste est triée au passage).
fn median(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2.0
    }
}

/// Présente le résultat de chaque serveur : strate, écart de l'horloge, délai réseau et état, avec un texte de synthèse sur l'écart de la machine.
fn report(names: &[String], results: &[Result<Sample, String>]) -> Output {
    let mut grid = Grid::new(&[tr("Serveur", "Server"), tr("Adresse", "Address"), tr("Strate", "Stratum"), tr("Écart de cette machine", "Offset of this machine"), tr("Délai réseau", "Network delay"), tr("État", "Status")]);
    let mut offsets: Vec<f64> = Vec::new();
    for (name, result) in names.iter().zip(results) {
        match result {
            Ok(sample) => {
                // `offset` est calculé du point de vue de la machine : positif = le serveur est en avance, donc la machine retarde.
                let machine = -sample.offset;
                offsets.push(machine);
                grid.push(vec![
                    name.clone(),
                    sample.address.ip().to_string(),
                    sample.stratum.to_string(),
                    format_offset(machine),
                    format!("{:.0} ms", sample.delay * 1000.0),
                    tr("Répond", "Responds").into(),
                ]);
            }
            Err(reason) => grid.push(vec![name.clone(), "—".into(), "—".into(), "—".into(), "—".into(), reason.clone()]),
        }
    }
    let mut rows = vec![(tr("Serveurs interrogés", "Servers queried").to_string(), names.len().to_string()), (tr("Ont répondu", "Responded").into(), offsets.len().to_string())];
    let text = if offsets.is_empty() {
        rows.push((tr("Verdict", "Verdict").into(), tr("aucun serveur de temps n'a répondu : port UDP 123 bloqué ou pas d'accès à internet", "no time server answered: UDP port 123 blocked or no internet access").into()));
        tr("Le protocole NTP utilise le port UDP 123 : certains pare-feu ou réseaux d'entreprise le bloquent. Essayez le serveur de temps de votre entreprise ou de votre box.", "The NTP protocol uses UDP port 123: some firewalls or company networks block it. Try your company's or your router's time server.").to_string()
    } else {
        let middle = median(&mut offsets);
        rows.push((tr("Écart médian de l'horloge", "Median clock offset").into(), format!("{} ({})", format_offset(middle), if middle < 0.0 { tr("en retard", "behind") } else { tr("en avance", "ahead") })));
        rows.push((tr("Verdict", "Verdict").into(), judge(middle).into()));
        tr("« Écart » : + = l'horloge de cette machine avance, − = elle retarde. Le délai réseau est retiré du calcul ; un écart de quelques millisecondes est normal. Pour corriger : Windows « Paramètres > Heure et langue > Synchroniser maintenant », Linux `timedatectl set-ntp true`, macOS « Réglages > Général > Date et heure ».", "“Offset”: + = this machine's clock is ahead, − = it is behind. The network delay is removed from the calculation; an offset of a few milliseconds is normal. To fix it: Windows “Settings > Time & language > Sync now”, Linux `timedatectl set-ntp true`, macOS “Settings > General > Date & Time”.").to_string()
    };
    Output::table(rows).with_grid(grid).with_text(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    /// Réponse de serveur dont l'horloge avance de `shift` secondes sur le client.
    fn server_reply(request: &[u8], shift: f64, stratum: u8) -> [u8; 48] {
        let t1 = from_ntp(&request[40..48]);
        let mut reply = [0u8; 48];
        reply[0] = 0b00_100_100;
        reply[1] = stratum;
        reply[24..32].copy_from_slice(&request[40..48]);
        reply[32..40].copy_from_slice(&to_ntp(t1 + shift));
        reply[40..48].copy_from_slice(&to_ntp(t1 + shift));
        reply
    }

    fn fake_server(shift: f64, stratum: u8) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        thread::spawn(move || {
            let mut buffer = [0u8; 64];
            if let Ok((length, from)) = socket.recv_from(&mut buffer) {
                let _ = socket.send_to(&server_reply(&buffer[..length], shift, stratum), from);
            }
        });
        address
    }

    #[test]
    fn timestamps_round_trip_and_the_request_is_well_formed() {
        let t = 1_766_000_000.25;
        assert!((from_ntp(&to_ntp(t)) - t).abs() < 1e-6);
        let packet = request(t);
        assert_eq!(packet[0], 0x23); // version 4, mode client
        assert!((from_ntp(&packet[40..48]) - t).abs() < 1e-6);
    }

    #[test]
    fn the_offset_is_measured_against_a_local_server() {
        let address = fake_server(2.5, 2);
        let sample = ask(&address.to_string(), Duration::from_secs(2)).unwrap();
        assert!((sample.offset - 2.5).abs() < 0.1, "{}", sample.offset);
        assert!(sample.delay < 0.5);
        assert_eq!(sample.stratum, 2);
    }

    #[test]
    fn refusals_garbage_and_silence_are_reported() {
        let t = 100.0;
        let ok = server_reply(&request(t), 0.0, 3);
        assert!(parse_reply(&ok, t, t + 0.01).is_ok());
        assert!(parse_reply(&ok[..20], t, t).unwrap_err().contains("courte"));
        let kod = server_reply(&request(t), 0.0, 0);
        assert!(parse_reply(&kod, t, t).unwrap_err().contains("refuse"));
        let mut unsynced = ok;
        unsynced[0] |= 0b1100_0000;
        assert!(parse_reply(&unsynced, t, t).unwrap_err().contains("synchronisé"));
        assert!(parse_reply(&server_reply(&request(t), 0.0, 3), 500.0, 500.0).unwrap_err().contains("correspond pas"));
        let mut client = ok;
        client[0] = 0x23;
        assert!(parse_reply(&client, t, t).is_err());
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(ask(&silent.local_addr().unwrap().to_string(), Duration::from_millis(300)).unwrap_err().contains("pas de réponse"));
    }

    #[test]
    fn offsets_are_formatted_and_judged() {
        assert_eq!(format_offset(0.035), "+35 ms");
        assert_eq!(format_offset(-0.2), "−200 ms");
        assert_eq!(format_offset(2.5), "+2,50 s");
        assert_eq!(format_offset(-300.0), "−5,0 min");
        assert_eq!(judge(0.01), "horloge exacte");
        assert!(judge(-0.5).contains("faible"));
        assert!(judge(10.0).contains("2FA"));
        assert!(judge(-4000.0).contains("fausse"));
    }

    #[test]
    fn the_report_flips_the_sign_for_the_machine_and_uses_the_median() {
        let names = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let sample = |offset| Ok(Sample { address: "10.0.0.1:123".parse().unwrap(), stratum: 2, offset, delay: 0.02 });
        let output = report(&names, &[sample(0.4), sample(0.5), Err("pas de réponse".into())]);
        let grid = output.grid.unwrap();
        assert_eq!(grid.rows[0][3], "−400 ms"); // le serveur avance de 0,4 s : la machine retarde
        assert_eq!(grid.rows[2][5], "pas de réponse");
        assert!(output.table.iter().any(|e| e.label == "Écart médian de l'horloge" && e.value.contains("en retard")));
        let none = report(&names, &[Err("x".into()), Err("y".into()), Err("z".into())]);
        assert!(none.table.iter().any(|e| e.label == "Verdict" && e.value.contains("aucun")));
    }

    #[test]
    fn the_custom_server_is_validated() {
        assert!(NtpTest.run(&Input::new().with("custom", "a b;c")).is_err());
        assert_eq!(median(&mut [3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median(&mut [4.0, 1.0]), 2.5);
    }
}
