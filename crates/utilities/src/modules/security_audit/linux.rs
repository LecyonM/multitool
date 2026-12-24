//! Contrôles Linux : fichiers de configuration et réglages du noyau, lus sans droits particuliers.
//! Ce que seul root peut lire est signalé « Non vérifié ».

use super::host::Host;
use super::{Finding, Level};

/// Contrôles de base de Linux : ASLR, pare-feu, SSH, comptes, droits des fichiers sensibles et redémarrage en attente.
pub fn checks(host: &dyn Host) -> Vec<Finding> {
    let mut out = vec![aslr(host), firewall(host)];
    out.extend(ssh(host));
    out.extend(accounts(host));
    out.extend(permissions(host));
    if host.read("/var/run/reboot-required").is_some() || host.read("/run/reboot-required").is_some() {
        out.push(Finding::new(
            Level::Low,
            "Redémarrage en attente",
            "Des mises à jour (souvent du noyau) attendent un redémarrage pour être actives.",
            "Redémarrez la machine.",
        ));
    }
    out
}

/// Vérifie que la randomisation de l'espace mémoire (ASLR) est complète.
fn aslr(host: &dyn Host) -> Finding {
    let title = "Randomisation de l'espace mémoire (ASLR)";
    match host.read("/proc/sys/kernel/randomize_va_space").map(|s| s.trim().to_string()) {
        Some(v) if v == "2" => Finding::ok(title, "ASLR complet."),
        Some(v) => Finding::new(
            Level::High,
            title,
            &format!("ASLR est réduit ou désactivé (valeur {v})."),
            "En root : sysctl -w kernel.randomize_va_space=2, et mettez-le dans /etc/sysctl.d/ pour le garder après redémarrage.",
        ),
        None => Finding::unknown(title, "Réglage illisible."),
    }
}

/// Vérifie qu'un pare-feu courant (ufw ou firewalld) est actif ; un pare-feu écrit à la main n'est pas détecté sans les droits root.
fn firewall(host: &dyn Host) -> Finding {
    let title = "Pare-feu";
    let ufw = host.read("/etc/ufw/ufw.conf").is_some_and(|c| c.lines().any(|l| l.trim().eq_ignore_ascii_case("ENABLED=yes")));
    let firewalld = host.run("systemctl", &["is-active", "firewalld"]).is_some_and(|s| s.trim() == "active");
    if ufw || firewalld {
        return Finding::ok(title, if ufw { "ufw est activé." } else { "firewalld est actif." });
    }
    Finding::new(
        Level::Medium,
        title,
        "Aucun pare-feu courant (ufw, firewalld) n'est actif. Un pare-feu nftables ou iptables écrit à la main n'est pas détecté sans droits root.",
        "Installez et activez ufw : sudo apt install ufw && sudo ufw default deny incoming && sudo ufw enable (autorisez d'abord SSH si besoin : sudo ufw allow ssh).",
    )
}

/// Dernière valeur d'une directive `sshd_config` (la première gagne en réalité ; on garde la première).
fn directive(text: &str, key: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| {
            let mut parts = l.split_whitespace();
            parts.next().filter(|k| k.eq_ignore_ascii_case(key))?;
            parts.next().map(|v| v.to_ascii_lowercase())
        })
}

/// Analyse la configuration du serveur SSH (connexion directe en root, connexion par mot de passe) ; les fichiers de `sshd_config.d` passent avant le fichier principal.
fn ssh(host: &dyn Host) -> Vec<Finding> {
    let Some(main) = host.read("/etc/ssh/sshd_config") else { return Vec::new() };
    // Les fichiers de sshd_config.d sont lus avant le fichier principal (la première valeur compte).
    let mut text = String::new();
    let mut extras = host.list("/etc/ssh/sshd_config.d");
    extras.sort();
    for name in extras.iter().filter(|n| n.ends_with(".conf")) {
        text.push_str(&host.read(&format!("/etc/ssh/sshd_config.d/{name}")).unwrap_or_default());
        text.push('\n');
    }
    text.push_str(&main);
    let mut out = Vec::new();
    let root = directive(&text, "PermitRootLogin");
    out.push(match root.as_deref() {
        Some("yes") => Finding::new(
            Level::High,
            "SSH : connexion directe en root",
            "PermitRootLogin est à « yes ».",
            "Dans /etc/ssh/sshd_config : PermitRootLogin no (ou prohibit-password), puis sudo systemctl restart ssh.",
        ),
        _ => Finding::ok("SSH : connexion directe en root", "Refusée ou limitée aux clés."),
    });
    let password = directive(&text, "PasswordAuthentication");
    out.push(match password.as_deref() {
        Some("no") => Finding::ok("SSH : connexion par mot de passe", "Désactivée (clés seulement)."),
        _ => Finding::new(
            Level::Medium,
            "SSH : connexion par mot de passe",
            "Les mots de passe sont acceptés : exposés à l'essai massif de mots de passe si SSH est joignable.",
            "Installez une clé (ssh-copy-id), puis dans /etc/ssh/sshd_config : PasswordAuthentication no, et sudo systemctl restart ssh.",
        ),
    });
    out
}

/// Cherche les comptes qui n'ont pas de mot de passe (lecture de `/etc/shadow`).
fn accounts(host: &dyn Host) -> Vec<Finding> {
    let title = "Comptes sans mot de passe";
    let Some(shadow) = host.read("/etc/shadow") else {
        return vec![Finding::unknown(title, "/etc/shadow n'est lisible que par root : relancez l'audit en administrateur pour ce contrôle.")];
    };
    let empty: Vec<&str> = shadow
        .lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            let (user, hash) = (f.next()?, f.next()?);
            hash.is_empty().then_some(user)
        })
        .collect();
    if empty.is_empty() {
        vec![Finding::ok(title, "Tous les comptes ont un mot de passe ou sont verrouillés.")]
    } else {
        vec![Finding::new(
            Level::Critical,
            title,
            &format!("Compte(s) sans mot de passe : {}.", empty.join(", ")),
            "Définissez un mot de passe (sudo passwd <compte>) ou verrouillez le compte (sudo passwd -l <compte>).",
        )]
    }
}

/// Vérifie les droits de `/etc/shadow` et `/etc/passwd` (lisibles ou modifiables par tous = critique).
fn permissions(host: &dyn Host) -> Vec<Finding> {
    let mut out = Vec::new();
    // (fichier, bits interdits, gravité, constat)
    let rules: [(&str, u32, Level, &str); 2] = [
        ("/etc/shadow", 0o006, Level::Critical, "est lisible ou modifiable par tous les utilisateurs : les empreintes des mots de passe sont exposées."),
        ("/etc/passwd", 0o002, Level::Critical, "est modifiable par tous les utilisateurs : n'importe qui peut créer un compte root."),
    ];
    for (path, forbidden, level, bad) in rules {
        let title = format!("Droits de {path}");
        out.push(match host.mode(path) {
            None => Finding::unknown(&title, "Fichier illisible ou absent."),
            Some(mode) if mode & forbidden != 0 => Finding::new(
                level,
                &title,
                &format!("{path} {bad} (droits {mode:o})."),
                &format!("En root : chmod {} {path}", if path == "/etc/shadow" { "640" } else { "644" }),
            ),
            Some(mode) => Finding::ok(&title, &format!("Droits corrects ({mode:o}).")),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::host::FakeHost;
    use super::*;

    fn find<'a>(f: &'a [Finding], title: &str) -> &'a Finding {
        f.iter().find(|x| x.title.contains(title)).unwrap_or_else(|| panic!("{title}"))
    }

    #[test]
    fn weak_machine_is_flagged() {
        let f = checks(&FakeHost::linux_bad());
        assert_eq!(find(&f, "ASLR").level, Level::High);
        assert_eq!(find(&f, "root").level, Level::High);
        assert_eq!(find(&f, "mot de passe").level, Level::Medium);
        assert_eq!(find(&f, "Pare-feu").level, Level::Medium);
        let accounts = find(&f, "sans mot de passe");
        assert_eq!(accounts.level, Level::Critical);
        assert!(accounts.detail.contains("bob") && !accounts.detail.contains("root"));
        assert_eq!(find(&f, "/etc/shadow").level, Level::Critical);
        assert_eq!(find(&f, "/etc/passwd").level, Level::Critical);
        assert_eq!(find(&f, "Redémarrage").level, Level::Low);
    }

    #[test]
    fn hardened_machine_is_conform() {
        let f = checks(&FakeHost::linux_good());
        for title in ["ASLR", "root", "mot de passe", "Pare-feu", "/etc/shadow", "/etc/passwd"] {
            assert_eq!(find(&f, title).level, Level::Ok, "{title}");
        }
        assert_eq!(find(&f, "sans mot de passe").level, Level::Unknown);
    }

    #[test]
    fn drop_in_files_override_the_main_ssh_config() {
        let mut host = FakeHost::linux_good();
        host.files.insert("/etc/ssh/sshd_config.d/50-cloud.conf".into(), "PasswordAuthentication yes\n".into());
        assert_eq!(find(&checks(&host), "mot de passe").level, Level::Medium);
    }

    #[test]
    fn comments_and_case_are_handled_in_ssh_directives() {
        assert_eq!(directive("#PermitRootLogin yes\npermitrootlogin No\n", "PermitRootLogin").as_deref(), Some("no"));
        assert_eq!(directive("Port 22\n", "PermitRootLogin"), None);
    }
}
