//! Noms des services courants associés aux numéros de port TCP.

use multitool_core::i18n::tr;

const SERVICES: &[(u16, &str)] = &[
    (20, "FTP (données)"),
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (25, "SMTP"),
    (53, "DNS"),
    (67, "DHCP"),
    (80, "HTTP"),
    (88, "Kerberos"),
    (110, "POP3"),
    (111, "RPC"),
    (123, "NTP"),
    (135, "RPC Windows"),
    (139, "NetBIOS"),
    (143, "IMAP"),
    (161, "SNMP"),
    (389, "LDAP"),
    (443, "HTTPS"),
    (445, "Partage Windows (SMB)"),
    (465, "SMTPS"),
    (514, "Syslog"),
    (548, "AFP (partage Apple)"),
    (587, "SMTP (soumission)"),
    (631, "Impression (IPP)"),
    (636, "LDAPS"),
    (873, "rsync"),
    (993, "IMAPS"),
    (995, "POP3S"),
    (1433, "SQL Server"),
    (1521, "Oracle"),
    (1883, "MQTT"),
    (2049, "NFS"),
    (3000, "Application web (dev)"),
    (3306, "MySQL / MariaDB"),
    (3389, "Bureau à distance (RDP)"),
    (5000, "UPnP / application web"),
    (5353, "mDNS"),
    (5432, "PostgreSQL"),
    (5900, "VNC"),
    (6379, "Redis"),
    (8000, "HTTP (alternatif)"),
    (8080, "HTTP (alternatif)"),
    (8443, "HTTPS (alternatif)"),
    (9100, "Impression (JetDirect)"),
    (27017, "MongoDB"),
    (32400, "Plex"),
    (62078, "Synchronisation iPhone"),
];

/// Ports de remplacement des mots-clés « courants », « web », « bases » et « admin » (champ des ports).
pub fn preset(word: &str) -> Option<Vec<u16>> {
    match word {
        "courants" | "common" => Some(SERVICES.iter().map(|(p, _)| *p).collect()),
        "web" => Some(vec![80, 443, 3000, 5000, 8000, 8080, 8443]),
        "bases" | "bdd" | "databases" | "db" => Some(vec![1433, 1521, 3306, 5432, 6379, 27017]),
        "admin" => Some(vec![22, 23, 3389, 5900, 5985, 5986, 161]),
        _ => None,
    }
}

/// Niveau de risque dans la langue courante (en interne : « Élevé », « Moyen », « Faible »).
pub fn level_label(level: &str) -> &'static str {
    match level {
        "Élevé" => tr("Élevé", "High"),
        "Moyen" => tr("Moyen", "Medium"),
        _ => tr("Faible", "Low"),
    }
}

/// Niveau de risque d'un port ouvert et conseil, pour les services qui ne devraient pas être exposés tels quels.
pub fn risk(port: u16) -> Option<(&'static str, &'static str)> {
    Some(match port {
        23 => ("Élevé", tr("Telnet n'est pas chiffré : remplacez-le par SSH", "Telnet is not encrypted: replace it with SSH")),
        21 => ("Moyen", tr("FTP envoie identifiants et fichiers en clair : préférez SFTP", "FTP sends credentials and files in clear text: prefer SFTP")),
        445 | 139 | 135 => ("Moyen", tr("Partage Windows : ne l'exposez jamais hors du réseau local", "Windows file sharing: never expose it outside the local network")),
        3389 => ("Élevé", tr("Bureau à distance : cible fréquente d'attaques, protégez-le par VPN et authentification forte", "Remote desktop: a frequent target of attacks, protect it with a VPN and strong authentication")),
        5900 => ("Élevé", tr("VNC est souvent mal protégé : passez par un VPN ou un tunnel SSH", "VNC is often poorly protected: go through a VPN or an SSH tunnel")),
        6379 | 27017 | 9200 | 11211 => ("Élevé", tr("Base de données sans mot de passe par défaut : à limiter au réseau local", "Database with no password by default: restrict it to the local network")),
        3306 | 5432 | 1433 | 1521 => ("Moyen", tr("Base de données : limitez l'accès aux machines qui en ont besoin", "Database: restrict access to the machines that need it")),
        161 => ("Moyen", tr("SNMP v1/v2 : la « communauté » circule en clair, désactivez-le s'il est inutile", "SNMP v1/v2: the “community” string travels in clear text, disable it if it is not needed")),
        111 | 2049 => ("Moyen", tr("NFS / RPC : réservez-les au réseau local", "NFS / RPC: keep them on the local network")),
        25 | 110 | 143 => ("Faible", tr("Courrier non chiffré : préférez les versions TLS (465, 993, 995)", "Unencrypted mail: prefer the TLS versions (465, 993, 995)")),
        80 | 8080 | 8000 => ("Faible", tr("Web non chiffré : vérifiez la redirection vers HTTPS", "Unencrypted web: check the redirect to HTTPS")),
        9100 => ("Faible", tr("Impression directe sans authentification", "Direct printing without authentication")),
        22 => ("Faible", tr("SSH : désactivez les mots de passe au profit des clés si la machine est exposée", "SSH: disable passwords in favor of keys if the machine is exposed")),
        _ => return None,
    })
}

/// Nom d'un service dans la langue courante (la table garde les noms français comme clés).
fn localized(name: &'static str) -> &'static str {
    match name {
        "FTP (données)" => tr("FTP (données)", "FTP (data)"),
        "RPC Windows" => tr("RPC Windows", "Windows RPC"),
        "Partage Windows (SMB)" => tr("Partage Windows (SMB)", "Windows file sharing (SMB)"),
        "AFP (partage Apple)" => tr("AFP (partage Apple)", "AFP (Apple file sharing)"),
        "SMTP (soumission)" => tr("SMTP (soumission)", "SMTP (submission)"),
        "Impression (IPP)" => tr("Impression (IPP)", "Printing (IPP)"),
        "Application web (dev)" => tr("Application web (dev)", "Web app (dev)"),
        "Bureau à distance (RDP)" => tr("Bureau à distance (RDP)", "Remote Desktop (RDP)"),
        "UPnP / application web" => tr("UPnP / application web", "UPnP / web app"),
        "HTTP (alternatif)" => tr("HTTP (alternatif)", "HTTP (alternate)"),
        "HTTPS (alternatif)" => tr("HTTPS (alternatif)", "HTTPS (alternate)"),
        "Impression (JetDirect)" => tr("Impression (JetDirect)", "Printing (JetDirect)"),
        "Synchronisation iPhone" => tr("Synchronisation iPhone", "iPhone sync"),
        other => other,
    }
}

/// Nom du service habituellement associé à ce port, ou « » s'il est inconnu.
pub fn service_name(port: u16) -> &'static str {
    SERVICES
        .iter()
        .find(|(p, _)| *p == port)
        .map_or("", |(_, name)| localized(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_and_unknown_ports() {
        assert_eq!(service_name(22), "SSH");
        assert_eq!(service_name(443), "HTTPS");
        assert_eq!(service_name(54321), "");
    }

    #[test]
    fn presets_and_risks_are_defined() {
        assert!(preset("web").unwrap().contains(&443));
        assert!(preset("courants").unwrap().len() > 30);
        assert!(preset("inconnu").is_none());
        assert_eq!(risk(23).unwrap().0, "Élevé");
        assert_eq!(risk(54321), None);
    }

    #[test]
    fn the_table_has_no_duplicate_port() {
        let mut ports: Vec<u16> = SERVICES.iter().map(|(p, _)| *p).collect();
        ports.sort_unstable();
        ports.dedup();
        assert_eq!(ports.len(), SERVICES.len());
    }
}
