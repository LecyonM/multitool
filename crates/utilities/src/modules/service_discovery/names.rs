//! Noms lisibles des types de service mDNS (`_ipp._tcp` → « Imprimante (IPP) ») et des types d'appareil UPnP.

use multitool_core::i18n::tr;
use multitool_core::tf;

/// `(type de service, libellé français, libellé anglais)` ; le type est écrit en minuscules, sans `.local`.
const SERVICES: &[(&str, &str, &str)] = &[
    ("_http._tcp", "Site web (HTTP)", "Web site (HTTP)"),
    ("_https._tcp", "Site web (HTTPS)", "Web site (HTTPS)"),
    ("_ssh._tcp", "Accès à distance (SSH)", "Remote access (SSH)"),
    ("_sftp-ssh._tcp", "Transfert de fichiers (SFTP)", "File transfer (SFTP)"),
    ("_ftp._tcp", "Serveur FTP", "FTP server"),
    ("_telnet._tcp", "Accès à distance (Telnet)", "Remote access (Telnet)"),
    ("_smb._tcp", "Partage de fichiers Windows (SMB)", "Windows file sharing (SMB)"),
    ("_afpovertcp._tcp", "Partage de fichiers Apple (AFP)", "Apple file sharing (AFP)"),
    ("_nfs._tcp", "Partage de fichiers (NFS)", "File sharing (NFS)"),
    ("_webdav._tcp", "Dossier WebDAV", "WebDAV folder"),
    ("_webdavs._tcp", "Dossier WebDAV (sécurisé)", "WebDAV folder (secure)"),
    ("_adisk._tcp", "Disque réseau (Time Machine)", "Network disk (Time Machine)"),
    ("_workstation._tcp", "Ordinateur (Linux)", "Computer (Linux)"),
    ("_device-info._tcp", "Informations sur l'appareil", "Device information"),
    ("_ipp._tcp", "Imprimante (IPP)", "Printer (IPP)"),
    ("_ipps._tcp", "Imprimante (IPP sécurisé)", "Printer (secure IPP)"),
    ("_printer._tcp", "Imprimante (LPD)", "Printer (LPD)"),
    ("_pdl-datastream._tcp", "Imprimante (impression directe)", "Printer (direct printing)"),
    ("_scanner._tcp", "Scanner", "Scanner"),
    ("_uscan._tcp", "Scanner (eSCL)", "Scanner (eSCL)"),
    ("_uscans._tcp", "Scanner (eSCL sécurisé)", "Scanner (secure eSCL)"),
    ("_privet._tcp", "Imprimante (Google Cloud Print)", "Printer (Google Cloud Print)"),
    ("_ptp._tcp", "Appareil photo (PTP)", "Camera (PTP)"),
    ("_airplay._tcp", "AirPlay (écran ou enceinte)", "AirPlay (screen or speaker)"),
    ("_raop._tcp", "AirPlay audio (enceinte)", "AirPlay audio (speaker)"),
    ("_airport._tcp", "Borne Wi-Fi Apple", "Apple Wi-Fi base station"),
    ("_companion-link._tcp", "Appareil Apple (Companion)", "Apple device (Companion)"),
    ("_remotepairing._tcp", "Appareil Apple (appairage)", "Apple device (pairing)"),
    ("_apple-mobdev2._tcp", "iPhone ou iPad (synchronisation Wi-Fi)", "iPhone or iPad (Wi-Fi sync)"),
    ("_sleep-proxy._udp", "Proxy de réveil Apple", "Apple wake proxy"),
    ("_homekit._tcp", "HomeKit (domotique)", "HomeKit (home automation)"),
    ("_hap._tcp", "HomeKit (accessoire)", "HomeKit (accessory)"),
    ("_googlecast._tcp", "Chromecast / Google Cast", "Chromecast / Google Cast"),
    ("_androidtvremote2._tcp", "Android TV (télécommande)", "Android TV (remote control)"),
    ("_amzn-wplay._tcp", "Amazon Fire TV", "Amazon Fire TV"),
    ("_spotify-connect._tcp", "Spotify Connect", "Spotify Connect"),
    ("_sonos._tcp", "Enceinte Sonos", "Sonos speaker"),
    ("_daap._tcp", "Bibliothèque iTunes", "iTunes library"),
    ("_dacp._tcp", "Télécommande iTunes", "iTunes remote"),
    ("_plexmediasvr._tcp", "Serveur Plex", "Plex server"),
    ("_xbmc-jsonrpc-h._tcp", "Kodi (commande à distance)", "Kodi (remote control)"),
    ("_nvstream._tcp", "NVIDIA GameStream", "NVIDIA GameStream"),
    ("_rfb._tcp", "Partage d'écran (VNC)", "Screen sharing (VNC)"),
    ("_presence._tcp", "Messagerie de proximité", "Proximity messaging"),
    ("_matter._tcp", "Matter (domotique)", "Matter (home automation)"),
    ("_matterc._udp", "Matter (appairage)", "Matter (pairing)"),
    ("_meshcop._udp", "Thread (réseau domotique)", "Thread (home automation network)"),
    ("_hue._tcp", "Pont Philips Hue", "Philips Hue bridge"),
    ("_esphomelib._tcp", "Appareil ESPHome", "ESPHome device"),
    ("_home-assistant._tcp", "Home Assistant", "Home Assistant"),
    ("_mqtt._tcp", "Serveur MQTT", "MQTT server"),
    ("_octoprint._tcp", "OctoPrint (imprimante 3D)", "OctoPrint (3D printer)"),
    ("_kdeconnect._udp", "KDE Connect", "KDE Connect"),
    ("_ntp._udp", "Serveur de temps (NTP)", "Time server (NTP)"),
    ("_snmp._udp", "SNMP", "SNMP"),
    ("_sip._udp", "Téléphonie (SIP)", "Telephony (SIP)"),
];

/// Libellé d'un type de service ; un type inconnu est montré tel quel, avec son protocole.
pub fn service_label(kind: &str) -> String {
    let lower = kind.to_lowercase();
    if let Some((_, french, english)) = SERVICES.iter().find(|(k, _, _)| *k == lower) {
        return tr(french, english).to_string();
    }
    match lower.rsplit_once('.') {
        Some((name, proto)) => tf!("Service {} ({})", "Service {} ({})", name.trim_start_matches('_'), proto.trim_start_matches('_').to_uppercase()),
        None => tf!("Service {lower}", "Service {lower}"),
    }
}

/// Libellé d'un type d'appareil UPnP (`urn:schemas-upnp-org:device:MediaRenderer:1`) ; `None` si ce n'est pas un type d'appareil.
pub fn device_label(urn: &str) -> Option<String> {
    let lower = urn.to_lowercase();
    if lower == "upnp:rootdevice" {
        return Some(tr("Appareil UPnP", "UPnP device").to_string());
    }
    let parts: Vec<&str> = urn.split(':').collect();
    // urn:<domaine>:device:<Type>:<version>
    let kind = match parts.as_slice() {
        ["urn", _, "device", kind, _] | ["urn", _, "device", kind] => *kind,
        _ => return None,
    };
    let label = match kind {
        "InternetGatewayDevice" => tr("Routeur / box (passerelle Internet)", "Router / home gateway (Internet gateway)"),
        "WANDevice" => tr("Accès Internet (WAN)", "Internet access (WAN)"),
        "WANConnectionDevice" => tr("Connexion Internet (WAN)", "Internet connection (WAN)"),
        "LANDevice" => tr("Réseau local (LAN)", "Local network (LAN)"),
        "WLANAccessPoint" => tr("Point d'accès Wi-Fi", "Wi-Fi access point"),
        "MediaServer" => tr("Serveur multimédia (DLNA)", "Media server (DLNA)"),
        "MediaRenderer" => tr("Lecteur multimédia (DLNA)", "Media player (DLNA)"),
        "Printer" => tr("Imprimante", "Printer"),
        "ScannerDevice" => tr("Scanner", "Scanner"),
        "DigitalSecurityCamera" => tr("Caméra", "Camera"),
        "BinaryLight" | "DimmableLight" => tr("Lampe", "Light"),
        "HVAC_System" | "HVAC_ZoneThermostat" => tr("Climatisation / thermostat", "Air conditioning / thermostat"),
        "ZonePlayer" => tr("Enceinte Sonos", "Sonos speaker"),
        "dial" => tr("Écran compatible DIAL (YouTube, Netflix)", "DIAL-compatible screen (YouTube, Netflix)"),
        "RemoteControlReceiver" => tr("Télévision (télécommande réseau)", "Television (network remote)"),
        "WFADevice" => tr("Wi-Fi (WPS)", "Wi-Fi (WPS)"),
        "Basic" => tr("Appareil UPnP", "UPnP device"),
        other => return Some(tf!("Appareil UPnP ({other})", "UPnP device ({other})")),
    };
    Some(label.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_services_have_a_french_label_and_unknown_ones_stay_readable() {
        assert_eq!(service_label("_ipp._tcp"), "Imprimante (IPP)");
        assert_eq!(service_label("_IPP._TCP"), "Imprimante (IPP)");
        assert_eq!(service_label("_foo-bar._udp"), "Service foo-bar (UDP)");
        assert_eq!(service_label("_zzz._tcp"), "Service zzz (TCP)");
    }

    #[test]
    fn upnp_types_are_named_and_services_are_not_devices() {
        assert_eq!(device_label("urn:schemas-upnp-org:device:InternetGatewayDevice:1").unwrap(), "Routeur / box (passerelle Internet)");
        assert_eq!(device_label("urn:schemas-upnp-org:device:MediaRenderer:2").unwrap(), "Lecteur multimédia (DLNA)");
        assert_eq!(device_label("urn:dial-multiscreen-org:device:dial:1").unwrap(), "Écran compatible DIAL (YouTube, Netflix)");
        assert_eq!(device_label("urn:schemas-upnp-org:device:Gadget:1").unwrap(), "Appareil UPnP (Gadget)");
        assert_eq!(device_label("upnp:rootdevice").unwrap(), "Appareil UPnP");
        assert!(device_label("urn:schemas-upnp-org:service:WANIPConnection:1").is_none());
        assert!(device_label("uuid:1234").is_none());
    }

    #[test]
    fn labels_follow_the_language() {
        multitool_core::with_lang(multitool_core::Lang::En, || {
            assert_eq!(service_label("_ipp._tcp"), "Printer (IPP)");
            assert_eq!(service_label("_zzz._tcp"), "Service zzz (TCP)");
            assert_eq!(device_label("urn:schemas-upnp-org:device:MediaRenderer:2").unwrap(), "Media player (DLNA)");
            assert_eq!(device_label("urn:schemas-upnp-org:device:Foo:1").unwrap(), "UPnP device (Foo)");
        });
        assert_eq!(service_label("_ipp._tcp"), "Imprimante (IPP)");
    }

}
