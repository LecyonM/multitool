//! « Wake-on-LAN » : envoie le « paquet magique » qui allume un PC éteint du réseau local.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

use multitool_core::i18n::tr;
use multitool_core::tf;
use multitool_core::{Field, Input, Output, Utility, UtilityError, UtilityInfo};
use serde_json::json;

/// Utilitaire « Wake-on-LAN » : sans état, toute la configuration vient des champs du formulaire.
pub struct WakeOnLan;

impl Utility for WakeOnLan {
    /// Métadonnées affichées dans la liste des outils (identifiant, titre, catégorie « Réseau », ordre 130).
    fn info(&self) -> UtilityInfo {
        UtilityInfo::new(
            "wake_on_lan",
            tr("Wake-on-LAN", "Wake-on-LAN"),
            tr("Allume à distance un ordinateur du réseau local à partir de son adresse MAC.", "Remotely powers on a computer on the local network from its MAC address."),
            "Réseau",
        ).order(130)
    }

    /// Formulaire : adresse MAC (obligatoire), adresse de diffusion (facultative, 255.255.255.255 par défaut) et port UDP (9 par défaut).
    fn fields(&self) -> Vec<Field> {
        vec![
            Field::text("mac", tr("Adresse MAC de l'ordinateur à allumer", "MAC address of the computer to wake"))
                .placeholder("AA:BB:CC:DD:EE:FF"),
            Field::text("broadcast", tr("Adresse de diffusion", "Broadcast address"))
                .default_value(json!("255.255.255.255"))
                .placeholder(tr("255.255.255.255 ou 192.168.1.255", "255.255.255.255 or 192.168.1.255"))
                .optional(),
            Field::number("port", tr("Port UDP", "UDP port"))
                .range(1.0, 65535.0)
                .default_value(json!(9)),
        ]
    }

    /// Valide la saisie (MAC, IPv4, port 1–65535) puis envoie le paquet magique en diffusion UDP.
    /// Erreur `InvalidInput` si la saisie est incorrecte, `Failed` si l'envoi échoue ; rien ne confirme que la machine a démarré.
    fn run(&self, input: &Input) -> Result<Output, UtilityError> {
        let mac = parse_mac(&input.string("mac")).ok_or_else(|| {
            UtilityError::InvalidInput(
                tr("Adresse MAC invalide : saisissez 6 paires de chiffres, par exemple AA:BB:CC:DD:EE:FF.", "Invalid MAC address: enter 6 pairs of digits, for example AA:BB:CC:DD:EE:FF.").into(),
            )
        })?;
        let broadcast_text = input.string("broadcast");
        let broadcast: Ipv4Addr = if broadcast_text.trim().is_empty() {
            Ipv4Addr::BROADCAST
        } else {
            broadcast_text.trim().parse().map_err(|_| {
                UtilityError::InvalidInput(tr("L'adresse de diffusion doit être une adresse IPv4, par exemple 255.255.255.255.", "The broadcast address must be an IPv4 address, for example 255.255.255.255.").into())
            })?
        };
        let port = input.number("port").unwrap_or(9.0);
        if !(1.0..=65535.0).contains(&port) {
            return Err(UtilityError::InvalidInput(tr("Le port doit être compris entre 1 et 65 535.", "The port must be between 1 and 65,535.").into()));
        }
        let target = SocketAddr::new(broadcast.into(), port as u16);
        send_magic_packet(&mac, target).map_err(UtilityError::Failed)?;
        Ok(Output::table(vec![
            (tr("Adresse MAC", "MAC address"), format_mac(&mac)),
            (tr("Envoyé à", "Sent to"), target.to_string()),
        ])
        .with_text(tr("Le paquet magique est parti (3 envois). Un ordinateur allumable à distance démarre en quelques secondes ; sinon vérifiez que « Wake-on-LAN » est activé dans son BIOS et dans les options de sa carte réseau, et qu'il est relié par câble. Cet outil ne peut pas savoir si la machine a bien démarré.", "The magic packet has been sent (3 times). A computer that can be woken remotely starts in a few seconds; otherwise check that “Wake-on-LAN” is enabled in its BIOS and in its network card options, and that it is connected by cable. This tool cannot tell whether the machine actually started.")))
    }
}

/// Accepte `AA:BB:CC:DD:EE:FF`, `aa-bb-cc-dd-ee-ff`, `aabb.ccdd.eeff` ou `aabbccddeeff`.
pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let digits: String = text
        .trim()
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.' | ' '))
        .collect();
    if digits.len() != 12 || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&digits[i * 2..i * 2 + 2], 16).ok()?;
    }
    // Les adresses toute à zéro ou toute à un ne désignent aucune machine réelle : rejetées.
    (mac != [0; 6] && mac != [0xff; 6]).then_some(mac)
}

/// Met une adresse MAC au format canonique `AA:BB:CC:DD:EE:FF` (majuscules, séparateur `:`).
pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// 6 octets 0xFF puis l'adresse MAC répétée 16 fois (102 octets).
pub fn magic_packet(mac: &[u8; 6]) -> Vec<u8> {
    let mut packet = vec![0xffu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(mac);
    }
    packet
}

/// Envoie le paquet magique 3 fois (l'UDP n'est pas fiable) depuis un port éphémère, option broadcast activée.
/// Renvoie un message français si la liaison ou l'envoi échoue.
fn send_magic_packet(mac: &[u8; 6], target: SocketAddr) -> Result<(), String> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| tf!("Envoi impossible : {e}", "Cannot send: {e}"))?;
    socket.set_broadcast(true).map_err(|e| tf!("Envoi impossible : {e}", "Cannot send: {e}"))?;
    let packet = magic_packet(mac);
    for _ in 0..3 {
        socket
            .send_to(&packet, target)
            .map_err(|e| tf!("Envoi impossible : {e} (réseau déconnecté ?)", "Cannot send: {e} (network disconnected?)"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn mac_addresses_are_read_in_every_usual_format() {
        let expected = Some([0xaa, 0xbb, 0xcc, 0x01, 0x02, 0x03]);
        for text in ["AA:BB:CC:01:02:03", "aa-bb-cc-01-02-03", "aabb.cc01.0203", "aabbcc010203", " AA BB CC 01 02 03 "] {
            assert_eq!(parse_mac(text), expected, "{text}");
        }
        for bad in ["", "AA:BB:CC", "ZZ:BB:CC:01:02:03", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", "AA:BB:CC:01:02:03:04"] {
            assert_eq!(parse_mac(bad), None, "{bad}");
        }
        assert_eq!(format_mac(&[0xaa, 1, 2, 3, 4, 0xff]), "AA:01:02:03:04:FF");
    }

    #[test]
    fn the_magic_packet_has_the_standard_layout() {
        let mac = [1, 2, 3, 4, 5, 6];
        let packet = magic_packet(&mac);
        assert_eq!(packet.len(), 102);
        assert!(packet[..6].iter().all(|&b| b == 0xff));
        assert!(packet[6..].chunks(6).all(|chunk| chunk == mac));
    }

    #[test]
    fn the_packet_really_arrives_on_the_network() {
        let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let port = receiver.local_addr().unwrap().port();
        let input = Input::new().with("mac", "AA:BB:CC:01:02:03").with("broadcast", "127.0.0.1").with("port", f64::from(port));
        let output = WakeOnLan.run(&input).unwrap();
        assert_eq!(output.table[0].value, "AA:BB:CC:01:02:03");
        let mut buffer = [0u8; 200];
        let (length, _) = receiver.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], &magic_packet(&[0xaa, 0xbb, 0xcc, 1, 2, 3])[..]);
        assert!(WakeOnLan.run(&Input::new().with("mac", "n'importe quoi")).is_err());
        assert!(WakeOnLan.run(&Input::new().with("mac", "AA:BB:CC:01:02:03").with("broadcast", "abc")).is_err());
    }
}
