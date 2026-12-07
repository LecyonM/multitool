//! Vérification de mise à jour au lancement : interroge l'API publique et gratuite de GitHub
//! (dernière « release » du dépôt) et compare avec la version installée. Rien n'est téléchargé ni
//! installé automatiquement : l'interface propose d'ouvrir la page de téléchargement.

use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

const REPO: &str = "LecyonM/multitool";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateInfo {
    pub version: String,
    pub current: String,
    /// Page de la version sur GitHub.
    pub url: String,
    /// Lien direct vers le fichier pour ce système, s'il existe.
    pub download: Option<String>,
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
    let download = wanted_suffixes().iter().find_map(|suffix| {
        release["assets"].as_array()?.iter().find_map(|asset| {
            let name = asset["name"].as_str()?;
            let link = asset["browser_download_url"].as_str()?;
            (name.ends_with(suffix) && is_github_link(link)).then(|| link.to_string())
        })
    });
    let mut notes = release["body"].as_str().unwrap_or("").trim().to_string();
    if notes.chars().count() > 1200 {
        notes = notes.chars().take(1200).collect::<String>() + "…";
    }
    Some(UpdateInfo {
        version: tag.trim_start_matches('v').to_string(),
        current: current.to_string(),
        url,
        download,
        notes,
    })
}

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
        .map_err(|e| format!("Vérification impossible : {e}"))?;
    match response.status().as_u16() {
        404 => Ok(None),
        200 => {
            let text = response
                .body_mut()
                .read_to_string()
                .map_err(|e| format!("Réponse illisible : {e}"))?;
            let release: Value =
                serde_json::from_str(&text).map_err(|e| format!("Réponse illisible : {e}"))?;
            Ok(from_release(&release, current))
        }
        code => Err(format!("GitHub a répondu {code}")),
    }
}

/// Ouvre une page du dépôt dans le navigateur (jamais une autre adresse).
pub fn open_page(url: &str) -> Result<(), String> {
    if !is_github_link(url) {
        return Err("Adresse refusée : seules les pages du dépôt Multitool s'ouvrent.".into());
    }
    // Essais de bout en bout : on ne lance pas de vrai navigateur.
    #[cfg(feature = "uninstaller-fixture")]
    if std::env::var_os("MULTITOOL_UPDATE_URL").is_some() {
        return Ok(());
    }
    // `that_detached` n'attend pas la fin du navigateur : l'interface ne se fige jamais.
    open::that_detached(url).map_err(|e| format!("Impossible d'ouvrir le navigateur : {e}"))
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
}
