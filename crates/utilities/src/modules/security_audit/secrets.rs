//! Comptes et secrets, identiques sur Windows et Linux : clés SSH sans phrase secrète, fichiers de mots de passe ou de
//! jetons oubliés dans le dossier personnel, identifiants en clair dans les fichiers de configuration et l'historique.
//! Tout est lu via [`Host`] ; aucun secret n'est affiché : seuls le nom du fichier et le type de problème le sont.

use super::host::Host;
use super::{Finding, Level};

use multitool_core::i18n::tr;
use multitool_core::tf;

/// Assemble un dossier et un chemin relatif avec le séparateur du système d'origine (Windows ou Unix).
fn join(home: &str, rel: &str) -> String {
    let sep = if home.contains('\\') { '\\' } else { '/' };
    format!("{}{sep}{}", home.trim_end_matches(['/', '\\']), rel.replace('/', &sep.to_string()))
}

/// Décode du Base64 (utilisé pour lire l'en-tête des clés privées).
fn b64(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => continue,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

/// `Some(true)` : clé privée protégée par une phrase secrète, `Some(false)` : en clair, `None` : pas une clé privée.
pub fn key_is_encrypted(text: &str) -> Option<bool> {
    if text.contains("BEGIN ENCRYPTED PRIVATE KEY") || text.contains("Proc-Type: 4,ENCRYPTED") {
        return Some(true);
    }
    if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
        let raw = b64(&body);
        let magic = b"openssh-key-v1\0";
        if !raw.starts_with(magic) {
            return Some(false);
        }
        let rest = &raw[magic.len()..];
        let len = u32::from_be_bytes(rest.get(0..4)?.try_into().ok()?) as usize;
        let cipher = rest.get(4..4 + len)?;
        return Some(cipher != b"none");
    }
    if text.contains("BEGIN RSA PRIVATE KEY") || text.contains("BEGIN PRIVATE KEY") || text.contains("BEGIN EC PRIVATE KEY") || text.contains("BEGIN DSA PRIVATE KEY") {
        return Some(false);
    }
    None
}

const SECRET_NAMES: &[&str] = &["password", "passwords", "motdepasse", "mot de passe", "mots de passe", "mdp", "passwd", "credentials", "identifiants", "secret", "token", "apikey", "api_key", "id_rsa", "id_ed25519", "private_key", "privatekey", "recovery key", "clé de récupération", "bitlocker"];
const SECRET_EXTS: &[&str] = &["pem", "pfx", "p12", "key", "ppk", "env"];
const FOLDERS: &[&str] = &["Desktop", "Documents", "Downloads", "Bureau", "Téléchargements"];

/// Vrai si le nom de fichier ressemble à un secret (clé, mot de passe, jeton, coffre…), hors fichiers courants sans risque.
fn is_secret_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    if lower.ends_with(".pub") {
        return false;
    }
    SECRET_NAMES.iter().any(|n| lower.contains(n)) && !matches!(ext, "exe" | "msi" | "dll" | "png" | "jpg" | "gif" | "html" | "md") || SECRET_EXTS.contains(&ext) && ext != "env" || lower == ".env"
}

const HISTORY: &[&str] = &[".bash_history", ".zsh_history", "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"];

/// Vrai si une ligne d'historique de commandes contient un mot de passe ou une clé passés en clair.
fn leaks_secret(line: &str) -> bool {
    let l = line.to_lowercase();
    l.contains("--password") || l.contains("password=") || l.contains("passwd=") || l.contains("-p'") || l.contains("api_key=") || l.contains("apikey=") || l.contains("token=") || l.contains("secret=") || l.contains("ghp_") || l.contains("sshpass -p") || l.contains("-password ") && l.contains("convertto-securestring") || line.contains("AKIA") && line.split("AKIA").nth(1).is_some_and(|r| r.chars().take(16).all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) && r.len() >= 16)
}

/// Cherche les secrets exposés dans le dossier personnel : clés SSH non chiffrées ou trop ouvertes, fichiers de secrets et historiques de commandes.
pub fn checks(host: &dyn Host) -> Vec<Finding> {
    let Some(home) = host.home() else {
        return vec![Finding::unknown(tr("Secrets dans le dossier personnel", "Secrets in the home folder"), tr("Dossier personnel introuvable : contrôle non effectué.", "Home folder not found: check not performed."))];
    };
    let mut out = ssh_key_findings(host, &home);
    out.extend(authorized_keys_finding(host, &home));
    out.extend(credential_files_finding(host, &home));
    out.extend(named_secret_files_finding(host, &home));
    out.extend(history_finding(host, &home));
    out
}

/// Clés privées de `~/.ssh` : protégées ou non par une phrase secrète, et droits d'accès.
fn ssh_key_findings(host: &dyn Host, home: &str) -> Vec<Finding> {
    let ssh_dir = join(home, ".ssh");
    let mut plain = Vec::new();
    let mut loose = Vec::new();
    let mut seen_keys = 0;
    for name in host.list(&ssh_dir) {
        if name.ends_with(".pub") || matches!(name.as_str(), "known_hosts" | "config" | "authorized_keys" | "known_hosts.old") {
            continue;
        }
        let path = join(&ssh_dir, &name);
        let Some(text) = host.read(&path) else { continue };
        let Some(encrypted) = key_is_encrypted(&text) else { continue };
        seen_keys += 1;
        if !encrypted {
            plain.push(name.clone());
        }
        if host.mode(&path).is_some_and(|m| m & 0o077 != 0) {
            loose.push(name);
        }
    }
    let mut out = Vec::new();
    if !plain.is_empty() {
        out.push(Finding::new(
            Level::Medium,
            tr("Clés SSH sans phrase secrète", "SSH keys without a passphrase"),
            &tf!("Clé(s) privée(s) non protégée(s) dans ~/.ssh : {}. Quiconque copie ce fichier se connecte à vos serveurs.", "Unprotected private key(s) in ~/.ssh: {}. Anyone who copies this file can log in to your servers.", plain.join(", ")),
            tr("Ajoutez une phrase secrète : ssh-keygen -p -f ~/.ssh/<clé>. Utilisez ssh-agent pour ne la saisir qu'une fois.", "Add a passphrase: ssh-keygen -p -f ~/.ssh/<key>. Use ssh-agent to type it only once."),
        ));
    } else if seen_keys > 0 {
        out.push(Finding::ok(tr("Clés SSH", "SSH keys"), &tf!("{seen_keys} clé(s) privée(s), toutes protégées par une phrase secrète.", "{seen_keys} private key(s), all protected by a passphrase.")));
    }
    if !loose.is_empty() {
        out.push(Finding::new(
            Level::High,
            tr("Clés SSH lisibles par d'autres utilisateurs", "SSH keys readable by other users"),
            &tf!("Droits trop ouverts sur : {}. OpenSSH refuse d'ailleurs ces clés.", "Permissions too open on: {}. OpenSSH refuses these keys anyway.", loose.join(", ")),
            tr("chmod 600 ~/.ssh/<clé> et chmod 700 ~/.ssh", "chmod 600 ~/.ssh/<key> and chmod 700 ~/.ssh"),
        ));
    }
    out
}

/// Clés publiques autorisées à entrer sur le compte sans mot de passe.
fn authorized_keys_finding(host: &dyn Host, home: &str) -> Option<Finding> {
    let text = host.read(&join(&join(home, ".ssh"), "authorized_keys"))?;
    let n = text.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#')).count();
    (n > 0).then(|| {
        Finding::new(
            Level::Low,
            tr("Clés autorisées à se connecter (authorized_keys)", "Keys allowed to log in (authorized_keys)"),
            &tf!("{n} clé(s) publique(s) permettent d'entrer sur ce compte sans mot de passe.", "{n} public key(s) allow logging in to this account without a password."),
            tr("Vérifiez que vous reconnaissez chacune (commentaire en fin de ligne) et supprimez les autres dans ~/.ssh/authorized_keys.", "Check that you recognise each one (comment at the end of the line) and delete the others in ~/.ssh/authorized_keys."),
        )
    })
}

/// Fichiers d'identifiants des outils courants (AWS, Git, Docker, npm…), avec ou sans droits trop ouverts.
fn credential_files_finding(host: &dyn Host, home: &str) -> Option<Finding> {
    let mut creds = Vec::new();
    for (rel, marker) in [(".aws/credentials", "aws_secret_access_key"), (".git-credentials", "://"), (".netrc", "password"), (".pgpass", ":"), (".my.cnf", "password"), (".docker/config.json", "\"auth\""), (".npmrc", "_authtoken"), (".config/gh/hosts.yml", "oauth_token"), (".kube/config", "client-key-data")] {
        let path = join(home, rel);
        if host.read(&path).is_some_and(|t| t.to_lowercase().contains(marker)) {
            let open = host.mode(&path).is_some_and(|m| m & 0o044 != 0);
            creds.push((rel, open));
        }
    }
    if creds.is_empty() {
        return None;
    }
    let open: Vec<&str> = creds.iter().filter(|c| c.1).map(|c| c.0).collect();
    let all: Vec<&str> = creds.iter().map(|c| c.0).collect();
    Some(if open.is_empty() {
        Finding::new(Level::Low, tr("Identifiants stockés en clair", "Credentials stored in clear text"), &tf!("Fichiers contenant des mots de passe ou des jetons : {}. C'est courant mais ils sont lisibles par tout programme lancé sous votre compte.", "Files containing passwords or tokens: {}. This is common but they can be read by any program run under your account.", all.join(", ")), tr("Préférez un gestionnaire d'identifiants (credential helper, trousseau) et révoquez les jetons inutiles.", "Prefer a credential manager (credential helper, keychain) and revoke unused tokens."))
    } else {
        Finding::new(Level::High, tr("Identifiants lisibles par d'autres utilisateurs", "Credentials readable by other users"), &tf!("Fichiers d'identifiants avec des droits trop ouverts : {}.", "Credential files with permissions that are too open: {}.", open.join(", ")), tr("chmod 600 sur ces fichiers, et changez les mots de passe ou jetons concernés.", "chmod 600 on these files, and change the passwords or tokens concerned."))
    })
}

/// Fichiers dont le nom promet des secrets, laissés dans les dossiers usuels.
fn named_secret_files_finding(host: &dyn Host, home: &str) -> Option<Finding> {
    let mut named = Vec::new();
    for folder in FOLDERS {
        let dir = join(home, folder);
        for name in host.list(&dir) {
            if is_secret_name(&name) {
                named.push(format!("{folder}/{name}"));
            }
        }
    }
    if named.is_empty() {
        return None;
    }
    named.sort();
    let shown: Vec<&str> = named.iter().take(6).map(String::as_str).collect();
    Some(Finding::new(
        Level::Medium,
        tr("Fichiers de mots de passe ou de clés laissés dans vos dossiers", "Password or key files left in your folders"),
        &tf!("{} fichier(s) au nom évocateur : {}{}.", "{} file(s) with a telling name: {}{}.", named.len(), shown.join(", "), if named.len() > 6 { "…" } else { "" }),
        tr("Déplacez-les dans un gestionnaire de mots de passe chiffré (Bitwarden, KeePass) puis supprimez les copies en clair.", "Move them into an encrypted password manager (Bitwarden, KeePass) then delete the clear-text copies."),
    ))
}

/// Mots de passe ou jetons tapés en clair dans l'historique des commandes.
fn history_finding(host: &dyn Host, home: &str) -> Option<Finding> {
    let mut leaky = Vec::new();
    for rel in HISTORY {
        if let Some(text) = host.read(&join(home, rel)) {
            let n = text.lines().filter(|l| leaks_secret(l)).count();
            if n > 0 {
                leaky.push(tf!("{} ({n} ligne(s))", "{} ({n} line(s))", rel.rsplit('/').next().unwrap_or(rel)));
            }
        }
    }
    (!leaky.is_empty()).then(|| {
        Finding::new(
            Level::Medium,
            tr("Mots de passe ou jetons dans l'historique des commandes", "Passwords or tokens in the command history"),
            &tf!("Des commandes tapées avec un secret en clair sont conservées : {}.", "Commands typed with a secret in clear text are kept: {}.", leaky.join(", ")),
            tr("Effacez ces lignes de l'historique, changez les secrets concernés, et saisissez-les à l'avenir via une invite ou une variable d'environnement.", "Delete these lines from the history, change the secrets concerned, and in future enter them through a prompt or an environment variable."),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::super::host::FakeHost;
    use super::*;

    const OPENSSH_PLAIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n";
    const OPENSSH_PROTECTED: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAAAAAB\n-----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn key_protection_is_read_from_the_file() {
        assert_eq!(key_is_encrypted(OPENSSH_PLAIN), Some(false));
        assert_eq!(key_is_encrypted(OPENSSH_PROTECTED), Some(true));
        assert_eq!(key_is_encrypted("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"), Some(true));
        assert_eq!(key_is_encrypted("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"), Some(false));
        assert_eq!(key_is_encrypted("ssh-ed25519 AAAA pub"), None);
    }

    #[test]
    fn unprotected_and_loose_keys_are_reported() {
        let mut host = FakeHost::linux_good();
        host.files.insert("/home/eliot/.ssh/id_ed25519".into(), OPENSSH_PLAIN.into());
        host.files.insert("/home/eliot/.ssh/id_work".into(), OPENSSH_PROTECTED.into());
        host.files.insert("/home/eliot/.ssh/id_work.pub".into(), "ssh-ed25519 AAAA".into());
        host.modes.insert("/home/eliot/.ssh/id_ed25519".into(), 0o644);
        let f = checks(&host);
        let plain = f.iter().find(|f| f.title.starts_with("Clés SSH sans phrase")).unwrap();
        assert!(plain.detail.contains("id_ed25519") && !plain.detail.contains("id_work"));
        assert_eq!(f.iter().find(|f| f.title.starts_with("Clés SSH lisibles")).unwrap().level, Level::High);
    }

    #[test]
    fn protected_keys_alone_are_conform() {
        let mut host = FakeHost::linux_good();
        host.files.insert("/home/eliot/.ssh/id_work".into(), OPENSSH_PROTECTED.into());
        host.modes.insert("/home/eliot/.ssh/id_work".into(), 0o600);
        let f = checks(&host);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].level, Level::Ok);
    }

    #[test]
    fn password_files_and_credentials_are_found_without_printing_secrets() {
        let mut host = FakeHost::linux_good();
        host.files.insert("/home/eliot/Documents/mots de passe.txt".into(), "banque: hunter2".into());
        host.files.insert("/home/eliot/Downloads/facture.pdf".into(), String::new());
        host.files.insert("/home/eliot/.aws/credentials".into(), "[default]\naws_secret_access_key=ABCDEF".into());
        host.modes.insert("/home/eliot/.aws/credentials".into(), 0o644);
        host.files.insert("/home/eliot/.bash_history".into(), "ls\nmysql -u root --password=hunter2\n".into());
        let f = checks(&host);
        let named = f.iter().find(|f| f.title.starts_with("Fichiers de mots de passe")).unwrap();
        assert!(named.detail.contains("mots de passe.txt") && !named.detail.contains("facture"));
        assert_eq!(f.iter().find(|f| f.title.starts_with("Identifiants lisibles")).unwrap().level, Level::High);
        assert!(f.iter().any(|f| f.title.starts_with("Mots de passe ou jetons dans l'historique")));
        assert!(f.iter().all(|f| !f.detail.contains("hunter2") && !f.detail.contains("ABCDEF")));
        assert!(f.iter().filter(|f| f.level < Level::Ok).all(|f| !f.fix.is_empty()));
    }

    #[test]
    fn a_clean_home_has_nothing_to_report() {
        assert!(checks(&FakeHost::linux_good()).is_empty());
    }

    #[test]
    fn windows_paths_are_joined_with_backslashes() {
        assert_eq!(join("C:\\Users\\eliot", ".ssh"), "C:\\Users\\eliot\\.ssh");
        assert_eq!(join("/home/eliot/", ".ssh"), "/home/eliot/.ssh");
    }
}
