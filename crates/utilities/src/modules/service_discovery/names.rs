//! Noms lisibles des types de service mDNS (`_ipp._tcp` → « Imprimante (IPP) ») et des types d'appareil UPnP.

/// `(type de service, libellé)` ; le type est écrit en minuscules, sans `.local`.
const SERVICES: &[(&str, &str)] = &[
    ("_http._tcp", "Site web (HTTP)"),
    ("_https._tcp", "Site web (HTTPS)"),
    ("_ssh._tcp", "Accès à distance (SSH)"),
    ("_sftp-ssh._tcp", "Transfert de fichiers (SFTP)"),
    ("_ftp._tcp", "Serveur FTP"),
    ("_telnet._tcp", "Accès à distance (Telnet)"),
    ("_smb._tcp", "Partage de fichiers Windows (SMB)"),
    ("_afpovertcp._tcp", "Partage de fichiers Apple (AFP)"),
    ("_nfs._tcp", "Partage de fichiers (NFS)"),
    ("_webdav._tcp", "Dossier WebDAV"),
    ("_webdavs._tcp", "Dossier WebDAV (sécurisé)"),
    ("_adisk._tcp", "Disque réseau (Time Machine)"),
    ("_workstation._tcp", "Ordinateur (Linux)"),
    ("_device-info._tcp", "Informations sur l'appareil"),
    ("_ipp._tcp", "Imprimante (IPP)"),
    ("_ipps._tcp", "Imprimante (IPP sécurisé)"),
    ("_printer._tcp", "Imprimante (LPD)"),
    ("_pdl-datastream._tcp", "Imprimante (impression directe)"),
    ("_scanner._tcp", "Scanner"),
    ("_uscan._tcp", "Scanner (eSCL)"),
    ("_uscans._tcp", "Scanner (eSCL sécurisé)"),
    ("_privet._tcp", "Imprimante (Google Cloud Print)"),
    ("_ptp._tcp", "Appareil photo (PTP)"),
    ("_airplay._tcp", "AirPlay (écran ou enceinte)"),
    ("_raop._tcp", "AirPlay audio (enceinte)"),
    ("_airport._tcp", "Borne Wi-Fi Apple"),
    ("_companion-link._tcp", "Appareil Apple (Companion)"),
    ("_remotepairing._tcp", "Appareil Apple (appairage)"),
    ("_apple-mobdev2._tcp", "iPhone ou iPad (synchronisation Wi-Fi)"),
    ("_sleep-proxy._udp", "Proxy de réveil Apple"),
    ("_homekit._tcp", "HomeKit (domotique)"),
    ("_hap._tcp", "HomeKit (accessoire)"),
    ("_googlecast._tcp", "Chromecast / Google Cast"),
    ("_androidtvremote2._tcp", "Android TV (télécommande)"),
    ("_amzn-wplay._tcp", "Amazon Fire TV"),
    ("_spotify-connect._tcp", "Spotify Connect"),
    ("_sonos._tcp", "Enceinte Sonos"),
    ("_daap._tcp", "Bibliothèque iTunes"),
    ("_dacp._tcp", "Télécommande iTunes"),
    ("_plexmediasvr._tcp", "Serveur Plex"),
    ("_xbmc-jsonrpc-h._tcp", "Kodi (commande à distance)"),
    ("_nvstream._tcp", "NVIDIA GameStream"),
    ("_rfb._tcp", "Partage d'écran (VNC)"),
    ("_presence._tcp", "Messagerie de proximité"),
    ("_matter._tcp", "Matter (domotique)"),
    ("_matterc._udp", "Matter (appairage)"),
    ("_meshcop._udp", "Thread (réseau domotique)"),
    ("_hue._tcp", "Pont Philips Hue"),
    ("_esphomelib._tcp", "Appareil ESPHome"),
    ("_home-assistant._tcp", "Home Assistant"),
    ("_mqtt._tcp", "Serveur MQTT"),
    ("_octoprint._tcp", "OctoPrint (imprimante 3D)"),
    ("_kdeconnect._udp", "KDE Connect"),
    ("_ntp._udp", "Serveur de temps (NTP)"),
    ("_snmp._udp", "SNMP"),
    ("_sip._udp", "Téléphonie (SIP)"),
];

/// Libellé d'un type de service ; un type inconnu est montré tel quel, avec son protocole.
pub fn service_label(kind: &str) -> String {
    let lower = kind.to_lowercase();
    if let Some((_, label)) = SERVICES.iter().find(|(k, _)| *k == lower) {
        return (*label).to_string();
    }
    match lower.rsplit_once('.') {
        Some((name, proto)) => format!("Service {} ({})", name.trim_start_matches('_'), proto.trim_start_matches('_').to_uppercase()),
        None => format!("Service {lower}"),
    }
}

/// Libellé d'un type d'appareil UPnP (`urn:schemas-upnp-org:device:MediaRenderer:1`) ; `None` si ce n'est pas un type d'appareil.
pub fn device_label(urn: &str) -> Option<String> {
    let lower = urn.to_lowercase();
    if lower == "upnp:rootdevice" {
        return Some("Appareil UPnP".to_string());
    }
    let parts: Vec<&str> = urn.split(':').collect();
    // urn:<domaine>:device:<Type>:<version>
    let kind = match parts.as_slice() {
        ["urn", _, "device", kind, _] | ["urn", _, "device", kind] => *kind,
        _ => return None,
    };
    let label = match kind {
        "InternetGatewayDevice" => "Routeur / box (passerelle Internet)",
        "WANDevice" => "Accès Internet (WAN)",
        "WANConnectionDevice" => "Connexion Internet (WAN)",
        "LANDevice" => "Réseau local (LAN)",
        "WLANAccessPoint" => "Point d'accès Wi-Fi",
        "MediaServer" => "Serveur multimédia (DLNA)",
        "MediaRenderer" => "Lecteur multimédia (DLNA)",
        "Printer" => "Imprimante",
        "ScannerDevice" => "Scanner",
        "DigitalSecurityCamera" => "Caméra",
        "BinaryLight" | "DimmableLight" => "Lampe",
        "HVAC_System" | "HVAC_ZoneThermostat" => "Climatisation / thermostat",
        "ZonePlayer" => "Enceinte Sonos",
        "dial" => "Écran compatible DIAL (YouTube, Netflix)",
        "RemoteControlReceiver" => "Télévision (télécommande réseau)",
        "WFADevice" => "Wi-Fi (WPS)",
        "Basic" => "Appareil UPnP",
        other => return Some(format!("Appareil UPnP ({other})")),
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
}
