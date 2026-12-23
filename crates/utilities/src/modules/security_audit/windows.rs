//! Contrôles Windows. Un seul script PowerShell en lecture seule répond `clé=valeur` ; une clé absente
//! (droits insuffisants, fonction non disponible) donne « Non vérifié », jamais « Conforme ».

use std::collections::HashMap;

use super::host::Host;
use super::{Finding, Level};

/// Script PowerShell en lecture seule : écrit des lignes `clé=valeur`. La fonction `P` avale les erreurs et n'écrit rien
/// si la valeur est absente, ce qui donne « Non vérifié » côté Rust plutôt qu'une fausse conformité.
const SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
function P($k, $b) { try { $v = & $b; if ($null -ne $v -and "$v" -ne '') { "$k=$v" } } catch {} }
P 'defender.rt' { (Get-MpComputerStatus).RealTimeProtectionEnabled }
P 'defender.sigage' { (Get-MpComputerStatus).AntivirusSignatureAge }
Get-NetFirewallProfile | ForEach-Object { "fw.$($_.Name)=$($_.Enabled)" }
P 'uac' { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA }
P 'smb1' { (Get-SmbServerConfiguration).EnableSMB1Protocol }
P 'rdp.deny' { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections }
P 'rdp.nla' { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp').UserAuthentication }
P 'guest' { (Get-LocalUser -Name 'Guest').Enabled }
P 'autologon' { (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').AutoAdminLogon }
P 'secureboot' { Confirm-SecureBootUEFI }
P 'hotfix.days' { [int]((Get-Date) - (Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1).InstalledOn).TotalDays }
P 'bitlocker' { (Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus }
"#;

/// Lance le script PowerShell et évalue ses réponses. Si PowerShell ne répond pas du tout, renvoie un unique constat « Non vérifié ».
pub fn checks(host: &dyn Host) -> Vec<Finding> {
    let Some(output) = host.run("powershell", &["-NoProfile", "-NonInteractive", "-Command", SCRIPT]) else {
        return vec![Finding::unknown(
            "Configuration de Windows",
            "PowerShell n'a pas répondu : les contrôles propres à Windows n'ont pas pu être faits.",
        )];
    };
    let values: HashMap<String, String> = output
        .lines()
        .filter_map(|l| l.trim().split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    evaluate(&values)
}

/// Lit un booléen texte (`true`/`1`/`on` ou `false`/`0`/`off`, sans tenir compte de la casse) ; `None` si absent ou inconnu.
fn flag(values: &HashMap<String, String>, key: &str) -> Option<bool> {
    match values.get(key)?.to_ascii_lowercase().as_str() {
        "true" | "1" | "on" => Some(true),
        "false" | "0" | "off" => Some(false),
        _ => None,
    }
}

/// Lit un entier ; `None` si la clé est absente ou n'est pas un nombre.
fn number(values: &HashMap<String, String>, key: &str) -> Option<i64> {
    values.get(key)?.parse().ok()
}

/// Ajoute un constat selon l'état lu : `problem` est la valeur (vrai/faux) qui constitue un problème, auquel cas on émet
/// `bad` avec la gravité `level` et le correctif `fix` ; sinon `good`. État inconnu (`None`) : « Non vérifié ».
#[allow(clippy::too_many_arguments)]
fn check(out: &mut Vec<Finding>, title: &str, state: Option<bool>, problem: bool, level: Level, bad: &str, good: &str, fix: &str) {
    out.push(match state {
        None => Finding::unknown(title, "Information indisponible (droits ou fonction absente)."),
        Some(s) if s == problem => Finding::new(level, title, bad, fix),
        Some(_) => Finding::ok(title, good),
    });
}

/// Transforme les valeurs lues en constats. Pure (aucun accès au système), donc testable sur n'importe quel OS.
fn evaluate(v: &HashMap<String, String>) -> Vec<Finding> {
    let mut out = Vec::new();
    check(
        &mut out,
        "Antivirus (protection en temps réel)",
        flag(v, "defender.rt"),
        false,
        Level::High,
        "La protection en temps réel de Microsoft Defender est désactivée (sans effet si un autre antivirus la remplace).",
        "Protection en temps réel active.",
        "Sécurité Windows > Protection contre les virus et menaces > Gérer les paramètres > activez la Protection en temps réel (ou vérifiez qu'un autre antivirus est actif).",
    );
    match number(v, "defender.sigage") {
        Some(age) if age > 7 => out.push(Finding::new(
            Level::Medium,
            "Définitions antivirus",
            &format!("Les définitions de Defender datent de {age} jours."),
            "Sécurité Windows > Protection contre les virus et menaces > Mises à jour de la protection > Rechercher les mises à jour.",
        )),
        Some(age) => out.push(Finding::ok("Définitions antivirus", &format!("À jour ({age} jour(s))."))),
        None => out.push(Finding::unknown("Définitions antivirus", "Information indisponible.")),
    }
    for (name, label) in [("Domain", "domaine"), ("Private", "privé"), ("Public", "public")] {
        check(
            &mut out,
            &format!("Pare-feu Windows (réseau {label})"),
            flag(v, &format!("fw.{name}")),
            false,
            Level::High,
            "Le pare-feu est désactivé pour ce type de réseau.",
            "Pare-feu actif.",
            "Sécurité Windows > Pare-feu et protection du réseau > choisissez le réseau > activez le Pare-feu Microsoft Defender.",
        );
    }
    check(
        &mut out,
        "Contrôle de compte d'utilisateur (UAC)",
        flag(v, "uac"),
        false,
        Level::High,
        "L'UAC est désactivé : un programme peut s'exécuter avec les droits administrateur sans demander.",
        "UAC actif.",
        "Panneau de configuration > Comptes d'utilisateurs > Modifier les paramètres UAC, puis redémarrez.",
    );
    check(
        &mut out,
        "Protocole SMBv1",
        flag(v, "smb1"),
        true,
        Level::Critical,
        "SMBv1 est activé : protocole obsolète exploité par des vers comme WannaCry (EternalBlue).",
        "SMBv1 désactivé.",
        "PowerShell (administrateur) : Set-SmbServerConfiguration -EnableSMB1Protocol $false  puis redémarrez.",
    );
    // fDenyTSConnections = 0 : le Bureau à distance est AUTORISÉ.
    check(
        &mut out,
        "Bureau à distance (RDP)",
        flag(v, "rdp.deny").map(|deny| !deny),
        true,
        Level::Medium,
        "Le Bureau à distance est activé : à n'exposer qu'au réseau local ou via VPN.",
        "Bureau à distance désactivé.",
        "Paramètres > Système > Bureau à distance > désactivez-le si vous ne vous en servez pas. Sinon, mot de passe fort et pare-feu limité au réseau local.",
    );
    // La NLA n'a de sens que si le Bureau à distance est activé.
    if flag(v, "rdp.deny") == Some(false) {
        check(
            &mut out,
            "Authentification réseau du Bureau à distance (NLA)",
            flag(v, "rdp.nla"),
            false,
            Level::High,
            "L'authentification au niveau du réseau est désactivée : n'importe qui atteint l'écran de connexion.",
            "NLA exigée.",
            "Paramètres > Système > Bureau à distance > cochez « Exiger l'authentification au niveau du réseau ».",
        );
    }
    check(
        &mut out,
        "Compte Invité",
        flag(v, "guest"),
        true,
        Level::Medium,
        "Le compte Invité est activé.",
        "Compte Invité désactivé.",
        "PowerShell (administrateur) : Disable-LocalUser -Name Guest",
    );
    check(
        &mut out,
        "Ouverture de session automatique",
        flag(v, "autologon"),
        true,
        Level::Medium,
        "Windows ouvre la session sans mot de passe au démarrage.",
        "Pas d'ouverture automatique.",
        "Touches Windows+R, tapez netplwiz, cochez « Les utilisateurs doivent entrer un nom et un mot de passe ».",
    );
    check(
        &mut out,
        "Démarrage sécurisé (Secure Boot)",
        flag(v, "secureboot"),
        false,
        Level::Medium,
        "Secure Boot est désactivé : un programme malveillant peut s'installer avant Windows.",
        "Secure Boot actif.",
        "Activez Secure Boot dans le BIOS/UEFI (le disque doit être en GPT).",
    );
    match number(v, "hotfix.days") {
        Some(days) if days > 60 => out.push(Finding::new(
            if days > 120 { Level::High } else { Level::Medium },
            "Mises à jour Windows",
            &format!("La dernière mise à jour installée date de {days} jours."),
            "Paramètres > Windows Update > Rechercher des mises à jour, puis installez-les et redémarrez.",
        )),
        Some(days) => out.push(Finding::ok("Mises à jour Windows", &format!("Dernière mise à jour il y a {days} jour(s)."))),
        None => out.push(Finding::unknown("Mises à jour Windows", "Date de dernière mise à jour indisponible.")),
    }
    check(
        &mut out,
        "Chiffrement du disque système (BitLocker)",
        flag(v, "bitlocker"),
        false,
        Level::Medium,
        "Le disque système n'est pas chiffré : un vol de l'ordinateur expose tous les fichiers.",
        "Disque chiffré.",
        "Paramètres > Confidentialité et sécurité > Chiffrement de l'appareil (ou BitLocker, selon l'édition de Windows).",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn level(findings: &[Finding], title: &str) -> Level {
        findings.iter().find(|f| f.title.contains(title)).unwrap_or_else(|| panic!("{title}")).level
    }

    #[test]
    fn dangerous_settings_are_flagged_with_the_right_level() {
        let f = evaluate(&map(&[("smb1", "True"), ("uac", "0"), ("fw.Public", "False"), ("rdp.deny", "0"), ("rdp.nla", "0"), ("hotfix.days", "130")]));
        assert_eq!(level(&f, "SMBv1"), Level::Critical);
        assert_eq!(level(&f, "UAC"), Level::High);
        assert_eq!(level(&f, "réseau public"), Level::High);
        assert_eq!(level(&f, "Bureau à distance (RDP)"), Level::Medium);
        assert_eq!(level(&f, "NLA"), Level::High);
        assert_eq!(level(&f, "Mises à jour"), Level::High);
    }

    #[test]
    fn safe_settings_are_conform_and_missing_values_are_unverified() {
        let f = evaluate(&map(&[("smb1", "False"), ("uac", "1"), ("rdp.deny", "1"), ("guest", "False"), ("hotfix.days", "10")]));
        assert_eq!(level(&f, "SMBv1"), Level::Ok);
        assert_eq!(level(&f, "UAC"), Level::Ok);
        assert_eq!(level(&f, "Bureau à distance (RDP)"), Level::Ok);
        assert_eq!(level(&f, "Compte Invité"), Level::Ok);
        assert_eq!(level(&f, "BitLocker"), Level::Unknown);
        assert_eq!(level(&f, "Secure Boot"), Level::Unknown);
        assert!(!f.iter().any(|x| x.title.contains("NLA")), "NLA n'a de sens que si le RDP est actif");
    }

    #[test]
    fn bitlocker_status_words_are_understood() {
        assert_eq!(level(&evaluate(&map(&[("bitlocker", "On")])), "BitLocker"), Level::Ok);
        assert_eq!(level(&evaluate(&map(&[("bitlocker", "Off")])), "BitLocker"), Level::Medium);
    }

    #[test]
    fn powershell_failure_is_reported_not_hidden() {
        let host = super::super::host::FakeHost { commands: HashMap::new(), ..super::super::host::FakeHost::windows(&[]) };
        let f = checks(&host);
        assert_eq!((f.len(), f[0].level), (1, Level::Unknown));
    }
}
