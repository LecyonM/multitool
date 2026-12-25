//! Vérification de mise à jour au lancement : interroge l'API publique et gratuite de GitHub
//! (dernière « release » du dépôt) et compare avec la version installée. Quand le système le permet
//! (Windows ; Linux en AppImage), « Mettre à jour maintenant » télécharge l'installateur, **vérifie son
//! empreinte SHA-256** (publiée par GitHub), lance l'installation puis ferme l'application. Sinon,
//! l'interface propose d'ouvrir la page de téléchargement.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use multitool_core::i18n::tr;
use multitool_core::tf;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

const REPO: &str = "LecyonM/multitool";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateInfo {
    pub version: String,
    pub current: String,
    /// Page de la version sur GitHub.
    pub url: String,
    /// Lien direct vers le fichier pour ce système, s'il existe.
    pub download: Option<String>,
    /// Taille annoncée par GitHub pour ce fichier.
    pub size: Option<u64>,
    /// Empreinte SHA-256 publiée par GitHub pour ce fichier (64 caractères hexadécimaux).
    pub sha256: Option<String>,
    /// Vrai si l'application sait installer cette mise à jour toute seule sur ce système.
    pub auto: bool,
    pub notes: String,
}

/// `v1.2.3` ou `1.2.3` -> (1, 2, 3). Les versions de préversion (`1.2.3-beta`) sont refusées.
fn parse_version(text: &str) -> Option<(u64, u64, u64)> {
    let text = text.trim().trim_start_matches('v');
    if text.contains(['-', '+']) {
        return None;
    }
    let mut parts = text.split('.').map(|p| p.parse::<u64>().ok());
    let version = (parts.next()??, parts.next()??, parts.next()??);
    parts.next().is_none().then_some(version)
}

/// Vrai si l'adresse pointe vers le dépôt officiel sur GitHub (les autres liens ne sont jamais ouverts ni téléchargés).
fn is_github_link(url: &str) -> bool {
    url.starts_with(&format!("https://github.com/{REPO}/"))
}

/// Fichier d'installation propre au système courant.
fn wanted_suffixes() -> &'static [&'static str] {
    if cfg!(windows) {
        &["-setup.exe"]
    } else if cfg!(target_os = "macos") {
        &[".dmg"]
    } else {
        &[".AppImage", ".deb", ".rpm"]
    }
}

/// Lit la réponse de `/releases/latest` ; `None` s'il n'y a rien de plus récent ou si elle est inutilisable.
pub fn from_release(release: &Value, current: &str) -> Option<UpdateInfo> {
    if release["draft"].as_bool() == Some(true) || release["prerelease"].as_bool() == Some(true) {
        return None;
    }
    let tag = release["tag_name"].as_str()?;
    if parse_version(tag)? <= parse_version(current)? {
        return None;
    }
    let url = release["html_url"]
        .as_str()
        .filter(|u| is_github_link(u))?
        .to_string();
    let asset = wanted_suffixes().iter().find_map(|suffix| {
        release["assets"].as_array()?.iter().find(|asset| {
            let name = asset["name"].as_str().unwrap_or("");
            let link = asset["browser_download_url"].as_str().unwrap_or("");
            name.ends_with(suffix) && is_trusted_download(link)
        })
    });
    let download = asset.and_then(|a| a["browser_download_url"].as_str().map(str::to_string));
    let size = asset.and_then(|a| a["size"].as_u64());
    let sha256 = asset
        .and_then(|a| a["digest"].as_str())
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_lowercase);
    let auto = download.as_deref().is_some_and(can_install_by_itself)
        && (sha256.is_some() || size.is_some());
    let mut notes = release["body"].as_str().unwrap_or("").trim().to_string();
    if notes.chars().count() > 1200 {
        notes = notes.chars().take(1200).collect::<String>() + "…";
    }
    Some(UpdateInfo {
        version: tag.trim_start_matches('v').to_string(),
        current: current.to_string(),
        url,
        download,
        size,
        sha256,
        auto,
        notes,
    })
}

/// Chemin de l'AppImage en cours d'exécution (défini par le lanceur AppImage).
fn running_appimage() -> Option<PathBuf> {
    std::env::var_os("APPIMAGE")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
}

/// L'application sait-elle installer ce fichier toute seule ? Windows : l'installateur `-setup.exe` (jamais en mode portable :
/// il installerait une seconde copie ailleurs, il faut remplacer le programme à la main) ;
/// Linux : seulement quand on tourne en AppImage (un .deb ou .rpm demande les droits administrateur).
fn can_install_by_itself(download: &str) -> bool {
    if cfg!(windows) {
        download.ends_with("-setup.exe") && !crate::portable::is_active()
    } else if cfg!(target_os = "linux") {
        download.ends_with(".AppImage") && running_appimage().is_some()
    } else {
        false
    }
}

/// Adresse de l'API qui donne la dernière version publiée (modifiable seulement dans la version de test).
fn api_url() -> String {
    #[cfg(feature = "uninstaller-fixture")]
    if let Ok(url) = std::env::var("MULTITOOL_UPDATE_URL") {
        return url;
    }
    format!("https://api.github.com/repos/{REPO}/releases/latest")
}

/// `Ok(None)` : à jour, ou aucune version publiée. `Err` : pas de réseau, limite de GitHub atteinte… (l'interface l'ignore).
pub fn check(current: &str) -> Result<Option<UpdateInfo>, String> {
    let config = ureq::Agent::config_builder()
        .user_agent(format!("Multitool/{current}"))
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(8)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(&api_url())
        .header("Accept", "application/vnd.github+json")
        .call()
        .map_err(|e| tf!("Vérification impossible : {e}", "Unable to check: {e}"))?;
    match response.status().as_u16() {
        404 => Ok(None),
        200 => {
            let text = response
                .body_mut()
                .read_to_string()
                .map_err(|e| tf!("Réponse illisible : {e}", "Unreadable response: {e}"))?;
            let release: Value = serde_json::from_str(&text)
                .map_err(|e| tf!("Réponse illisible : {e}", "Unreadable response: {e}"))?;
            Ok(from_release(&release, current))
        }
        code => Err(tf!("GitHub a répondu {code}", "GitHub answered {code}")),
    }
}

/// Le fichier d'installation ne peut venir que du dépôt (ou, pour les essais de bout en bout, de la boucle locale).
fn is_trusted_download(url: &str) -> bool {
    #[cfg(feature = "uninstaller-fixture")]
    if std::env::var_os("MULTITOOL_UPDATE_URL").is_some() && url.starts_with("http://127.0.0.1:") {
        return true;
    }
    is_github_link(url)
}

/// Nom de fichier sûr tiré de l'adresse : lettres, chiffres, `.`, `_`, `-` seulement, extension attendue.
fn safe_file_name(url: &str) -> Result<String, String> {
    let name = url
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    let ok = !name.is_empty()
        && name.len() <= 120
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && wanted_suffixes().iter().any(|s| name.ends_with(s));
    ok.then(|| name.to_string()).ok_or_else(|| {
        tr(
            "Nom de fichier de mise à jour refusé.",
            "Update file name refused.",
        )
        .to_string()
    })
}

/// Octets en hexadécimal (pour comparer les empreintes SHA-256).
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Télécharge le fichier d'installation dans un dossier temporaire dédié et **vérifie son intégrité** :
/// empreinte SHA-256 si GitHub la publie, sinon taille exacte. Sans aucune des deux, la mise à jour est refusée.
/// `progress(fraction, message)` est appelé au fil du téléchargement.
pub fn download_installer(
    url: &str,
    sha256: Option<&str>,
    size: Option<u64>,
    progress: &dyn Fn(f64, String),
) -> Result<PathBuf, String> {
    if !is_trusted_download(url) {
        return Err(tr(
            "Adresse refusée : seul un fichier du dépôt Multitool peut être téléchargé.",
            "Address refused: only a file from the Multitool repository can be downloaded.",
        )
        .into());
    }
    if sha256.is_none() && size.is_none() {
        return Err(tr("Mise à jour refusée : GitHub ne publie ni empreinte ni taille pour ce fichier, son intégrité ne peut pas être vérifiée.", "Update refused: GitHub publishes neither a checksum nor a size for this file, so its integrity cannot be checked.").into());
    }
    let name = safe_file_name(url)?;
    let dir = std::env::temp_dir().join("multitool-update");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| {
        tf!(
            "Impossible de préparer le dossier temporaire : {e}",
            "Unable to prepare the temporary folder: {e}"
        )
    })?;
    let part = dir.join(format!("{name}.part"));
    let target = dir.join(&name);

    let config = ureq::Agent::config_builder()
        .user_agent(format!("Multitool/{}", env!("CARGO_PKG_VERSION")))
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_global(Some(Duration::from_secs(20 * 60)))
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| tf!("Téléchargement impossible : {e}", "Download failed: {e}"))?;
    if response.status().as_u16() != 200 {
        return Err(tf!(
            "Téléchargement refusé (code {}).",
            "Download refused (code {}).",
            response.status().as_u16()
        ));
    }
    let total = size.or_else(|| {
        response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
    });
    let mut reader = response.body_mut().as_reader();
    let mut out = fs::File::create(&part).map_err(|e| {
        tf!(
            "Impossible d'écrire le fichier : {e}",
            "Unable to write the file: {e}"
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let (mut done, mut last_report) = (0u64, 0u64);
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            tf!(
                "Téléchargement interrompu : {e}",
                "Download interrupted: {e}"
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(|e| {
            tf!(
                "Impossible d'écrire le fichier : {e}",
                "Unable to write the file: {e}"
            )
        })?;
        done += n as u64;
        if done - last_report >= 256 * 1024 {
            last_report = done;
            let (fraction, message) = match total {
                Some(t) if t > 0 => (
                    (done as f64 / t as f64).min(1.0),
                    tf!(
                        "Téléchargement : {} Mo sur {} Mo",
                        "Download: {} MB of {} MB",
                        done / 1_048_576,
                        t.div_ceil(1_048_576)
                    ),
                ),
                _ => (
                    0.0,
                    tf!(
                        "Téléchargement : {} Mo",
                        "Download: {} MB",
                        done / 1_048_576
                    ),
                ),
            };
            progress(fraction, message);
        }
    }
    drop(out);
    let verified = verify(done, &hex(&hasher.finalize()), sha256, size);
    if let Err(e) = verified {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    fs::rename(&part, &target).map_err(|e| {
        tf!(
            "Impossible de finaliser le fichier : {e}",
            "Unable to finalize the file: {e}"
        )
    })?;
    progress(
        1.0,
        tr(
            "Téléchargement terminé, intégrité vérifiée.",
            "Download complete, integrity verified.",
        )
        .into(),
    );
    Ok(target)
}

/// Vérifie le fichier téléchargé : empreinte SHA-256 publiée si elle existe, sinon taille attendue.
fn verify(
    done: u64,
    actual_sha: &str,
    sha256: Option<&str>,
    size: Option<u64>,
) -> Result<(), String> {
    if let Some(expected) = sha256 {
        if !actual_sha.eq_ignore_ascii_case(expected) {
            return Err(tr("Le fichier téléchargé ne correspond pas à l'empreinte publiée par GitHub : il est corrompu ou a été modifié. Il n'a pas été installé.", "The downloaded file does not match the checksum published by GitHub: it is corrupt or has been modified. It was not installed.").into());
        }
    } else if let Some(expected) = size {
        if expected != done {
            return Err(tf!("Le fichier téléchargé fait {done} octets au lieu de {expected} : téléchargement incomplet. Il n'a pas été installé.", "The downloaded file is {done} bytes instead of {expected}: incomplete download. It was not installed."));
        }
    }
    Ok(())
}

/// Commande Windows qui lance l'installateur NSIS : en mode « passif » (barre de progression, sans question), avec
/// relance de l'application à la fin. Passe par PowerShell `Start-Process` pour que la demande d'élévation (UAC) s'affiche
/// si l'installateur la réclame.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn windows_install_command(installer: &Path) -> (String, Vec<String>) {
    let path = installer.display().to_string().replace('\'', "''");
    (
        "powershell".to_string(),
        vec![
            "-NoProfile".into(),
            "-WindowStyle".into(),
            "Hidden".into(),
            "-Command".into(),
            format!("Start-Process -FilePath '{path}' -ArgumentList '/P','/R','/UPDATE'"),
        ],
    )
}

/// Remplace l'AppImage en cours d'exécution par la nouvelle (copie à côté, droits d'exécution, puis renommage
/// atomique : le fichier en cours d'utilisation reste valide jusqu'à la fermeture).
pub fn replace_appimage(new: &Path, target: &Path) -> Result<(), String> {
    let staging = target.with_extension("AppImage.update");
    fs::copy(new, &staging).map_err(|e| {
        tf!(
            "Impossible d'écrire à côté de l'AppImage ({}) : {e}",
            "Unable to write next to the AppImage ({}): {e}",
            target.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o755)).map_err(|e| {
            tf!(
                "Droits d'exécution impossibles : {e}",
                "Unable to set execute permissions: {e}"
            )
        })?;
    }
    fs::rename(&staging, target).map_err(|e| {
        let _ = fs::remove_file(&staging);
        tf!(
            "Impossible de remplacer l'AppImage : {e}",
            "Unable to replace the AppImage: {e}"
        )
    })
}

/// Télécharge, vérifie puis lance l'installation. Quand cette fonction réussit, l'appelant doit fermer l'application.
pub fn install(
    url: &str,
    sha256: Option<&str>,
    size: Option<u64>,
    progress: &dyn Fn(f64, String),
) -> Result<(), String> {
    if !can_install_by_itself(url) && !cfg!(feature = "uninstaller-fixture") {
        return Err(tr(
            "L'installation automatique n'est pas disponible pour ce mode d'installation.",
            "Automatic installation is not available for this installation mode.",
        )
        .into());
    }
    let file = download_installer(url, sha256, size, progress)?;
    progress(
        1.0,
        tr("Lancement de l'installation…", "Starting the installation…").into(),
    );
    launch(&file)
}

/// Windows : lance l'installateur, qui relance ensuite l'application.
#[cfg(windows)]
fn launch(installer: &Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let (program, args) = windows_install_command(installer);
    std::process::Command::new(program)
        .args(args)
        .creation_flags(0x0800_0000)
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            tf!(
                "Impossible de lancer l'installateur : {e}",
                "Unable to start the installer: {e}"
            )
        })
}

/// Linux : remplace l'AppImage en cours d'utilisation par la nouvelle version, puis la relance.
#[cfg(not(windows))]
fn launch(new_file: &Path) -> Result<(), String> {
    let target = running_appimage().ok_or(tr(
        "L'installation automatique n'est pas disponible pour ce mode d'installation.",
        "Automatic installation is not available for this installation mode.",
    ))?;
    replace_appimage(new_file, &target)?;
    let _ = fs::remove_file(new_file);
    std::process::Command::new(&target)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| {
            tf!(
                "La mise à jour est installée mais Multitool n'a pas pu se relancer : {e}",
                "The update is installed but Multitool could not restart: {e}"
            )
        })
}

/// Ouvre une page du dépôt dans le navigateur (jamais une autre adresse).
pub fn open_page(url: &str) -> Result<(), String> {
    if !is_github_link(url) {
        return Err(tr(
            "Adresse refusée : seules les pages du dépôt Multitool s'ouvrent.",
            "Address refused: only pages of the Multitool repository can be opened.",
        )
        .into());
    }
    // Essais de bout en bout : on ne lance pas de vrai navigateur.
    #[cfg(feature = "uninstaller-fixture")]
    if std::env::var_os("MULTITOOL_UPDATE_URL").is_some() {
        return Ok(());
    }
    // `that_detached` n'attend pas la fin du navigateur : l'interface ne se fige jamais.
    open::that_detached(url).map_err(|e| {
        tf!(
            "Impossible d'ouvrir le navigateur : {e}",
            "Unable to open the browser: {e}"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn release(tag: &str) -> Value {
        json!({
            "tag_name": tag, "draft": false, "prerelease": false,
            "html_url": format!("https://github.com/{REPO}/releases/tag/{tag}"),
            "body": "Nouveautés",
            "assets": [
                {"name": "Multitool_0.9.0_x64-setup.exe", "browser_download_url": format!("https://github.com/{REPO}/releases/download/{tag}/Multitool_0.9.0_x64-setup.exe")},
                {"name": "Multitool_0.9.0_universal.dmg", "browser_download_url": format!("https://github.com/{REPO}/releases/download/{tag}/Multitool_0.9.0_universal.dmg")},
                {"name": "Multitool_0.9.0_amd64.AppImage", "browser_download_url": format!("https://github.com/{REPO}/releases/download/{tag}/Multitool_0.9.0_amd64.AppImage")}
            ]
        })
    }

    #[test]
    fn versions_are_compared_numerically() {
        assert!(
            from_release(&release("v0.10.0"), "0.9.0").is_some(),
            "0.10 > 0.9"
        );
        assert!(from_release(&release("v1.0.0"), "0.9.9").is_some());
        assert!(
            from_release(&release("v0.5.0"), "0.5.0").is_none(),
            "même version"
        );
        assert!(
            from_release(&release("v0.4.0"), "0.5.0").is_none(),
            "plus ancienne"
        );
    }

    #[test]
    fn prereleases_drafts_and_odd_tags_are_ignored() {
        let mut r = release("v9.0.0");
        r["prerelease"] = json!(true);
        assert!(from_release(&r, "0.1.0").is_none());
        let mut r = release("v9.0.0");
        r["draft"] = json!(true);
        assert!(from_release(&r, "0.1.0").is_none());
        for tag in ["v9.0.0-beta", "nightly", "v9.0", "v9.0.0.1", ""] {
            assert!(from_release(&release(tag), "0.1.0").is_none(), "{tag}");
        }
    }

    #[test]
    fn the_file_for_this_system_is_picked() {
        let info = from_release(&release("v0.9.0"), "0.1.0").unwrap();
        let link = info.download.unwrap();
        if cfg!(windows) {
            assert!(link.ends_with("-setup.exe"));
        } else if cfg!(target_os = "macos") {
            assert!(link.ends_with(".dmg"));
        } else {
            assert!(link.ends_with(".AppImage"));
        }
        assert_eq!(info.version, "0.9.0");
    }

    #[test]
    fn links_outside_the_repository_are_never_trusted() {
        let mut r = release("v0.9.0");
        r["html_url"] = json!("https://evil.example/releases/v0.9.0");
        assert!(from_release(&r, "0.1.0").is_none());
        let mut r = release("v0.9.0");
        r["assets"] = json!([{"name": "x-setup.exe", "browser_download_url": "https://evil.example/x-setup.exe"}]);
        assert!(from_release(&r, "0.1.0").unwrap().download.is_none());
        assert!(open_page("https://evil.example/").is_err());
        assert!(open_page("https://github.com/LecyonM/multitool-evil/").is_err());
    }

    #[test]
    fn long_notes_are_cut() {
        let mut r = release("v0.9.0");
        r["body"] = json!("a".repeat(5000));
        assert!(from_release(&r, "0.1.0").unwrap().notes.chars().count() <= 1201);
    }

    #[test]
    fn digest_and_size_come_from_the_asset_and_bad_digests_are_ignored() {
        let mut r = release("v0.9.0");
        let good = "a".repeat(64);
        r["assets"][0]["digest"] = json!(format!("sha256:{good}"));
        r["assets"][0]["size"] = json!(1234);
        r["assets"][2]["digest"] = json!(format!("sha256:{good}"));
        r["assets"][2]["size"] = json!(1234);
        let info = from_release(&r, "0.1.0").unwrap();
        if cfg!(windows) || !cfg!(target_os = "macos") {
            assert_eq!(info.sha256.as_deref(), Some(good.as_str()));
            assert_eq!(info.size, Some(1234));
        }
        r["assets"][0]["digest"] = json!("sha256:zz");
        r["assets"][2]["digest"] = json!("md5:abcd");
        assert_eq!(from_release(&r, "0.1.0").unwrap().sha256, None);
    }

    #[test]
    fn automatic_install_needs_a_verifiable_file() {
        // Sans empreinte ni taille, jamais d'installation automatique.
        let mut r = release("v0.9.0");
        for a in r["assets"].as_array_mut().unwrap() {
            a.as_object_mut().unwrap().remove("size");
        }
        assert!(!from_release(&r, "0.1.0").unwrap().auto);
        assert!(download_installer(
            "https://github.com/LecyonM/multitool/releases/download/v1/x-setup.exe",
            None,
            None,
            &|_, _| {}
        )
        .is_err());
    }

    #[test]
    fn only_repository_files_with_safe_names_are_downloaded() {
        let err = download_installer(
            "https://evil.example/Multitool_1_x64-setup.exe",
            Some(&"a".repeat(64)),
            None,
            &|_, _| {},
        )
        .unwrap_err();
        assert!(err.contains("refusée"));
        let err = download_installer(
            "http://127.0.0.1:9/Multitool_1_x64-setup.exe",
            Some(&"a".repeat(64)),
            None,
            &|_, _| {},
        )
        .unwrap_err();
        assert!(
            err.contains("refusée"),
            "la boucle locale n'est acceptée que pour les essais"
        );
        assert!(safe_file_name("https://github.com/LecyonM/multitool/releases/download/v1/Multitool_1.0.0_amd64.AppImage").is_ok() || cfg!(windows));
        for bad in [
            "https://github.com/x/..%2F..%2Fevil-setup.exe",
            "https://github.com/x/a b-setup.exe",
            "https://github.com/x/.hidden-setup.exe",
            "https://github.com/x/",
        ] {
            assert!(safe_file_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn integrity_check_rejects_modified_or_truncated_files() {
        let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify(3, sha, Some(sha), None).is_ok());
        assert!(
            verify(3, sha, Some(&sha.to_uppercase()), None).is_ok(),
            "casse ignorée"
        );
        let other = "0".repeat(64);
        assert!(
            verify(3, sha, Some(&other), Some(3))
                .unwrap_err()
                .contains("empreinte"),
            "l'empreinte prime sur la taille"
        );
        assert!(verify(2, sha, None, Some(3))
            .unwrap_err()
            .contains("incomplet"));
        assert!(verify(3, sha, None, Some(3)).is_ok());
    }

    #[test]
    fn windows_command_runs_the_installer_in_passive_mode_with_relaunch_and_escapes_quotes() {
        let (program, args) = windows_install_command(Path::new("C:\\Users\\O'Neil\\AppData\\Local\\Temp\\multitool-update\\Multitool_9.0.0_x64-setup.exe"));
        assert_eq!(program, "powershell");
        let script = args.last().unwrap();
        assert!(script.starts_with("Start-Process -FilePath 'C:"));
        assert!(script.contains("O''Neil"), "{script}");
        assert!(script.contains("'/P','/R','/UPDATE'"));
        assert!(args.contains(&"-NoProfile".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn the_running_appimage_is_replaced_atomically_and_made_executable() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("mt-appimage-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let old = dir.join("Multitool.AppImage");
        let new = dir.join("nouveau");
        fs::write(&old, "ancienne version").unwrap();
        fs::write(&new, "nouvelle version").unwrap();
        replace_appimage(&new, &old).unwrap();
        assert_eq!(fs::read_to_string(&old).unwrap(), "nouvelle version");
        assert_eq!(
            fs::metadata(&old).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(
            !dir.join("Multitool.AppImage.update").exists(),
            "pas de fichier temporaire oublié"
        );
        assert!(replace_appimage(&dir.join("absent"), &old).is_err());
        assert_eq!(
            fs::read_to_string(&old).unwrap(),
            "nouvelle version",
            "en cas d'échec, l'ancienne version reste intacte"
        );
        fs::remove_dir_all(&dir).ok();
    }
}
