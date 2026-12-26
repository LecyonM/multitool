//! Petites fonctions partagées par plusieurs utilitaires.

/// Octets en hexadécimal minuscule : `[0xde, 0xad]` → `"dead"`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `fichier.ext` → `fichier.ext.part` : nom du fichier provisoire écrit avant d'être renommé.
pub(crate) fn part_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".part");
    path.with_file_name(name)
}

/// Premier nom libre dans `dir` : `nom<suffixe>.ext`, puis `nom<suffixe> (2).ext`, `(3)`… Ni le fichier ni son
/// fichier provisoire `.part` ne doivent exister : on ne remplace jamais rien.
pub(crate) fn free_name(
    dir: &std::path::Path,
    stem: &str,
    ext: &str,
    suffix: &str,
) -> std::path::PathBuf {
    let dotted = if ext.is_empty() {
        String::new()
    } else {
        format!(".{ext}")
    };
    let mut n = 1;
    loop {
        let name = match n {
            1 => format!("{stem}{suffix}{dotted}"),
            _ => format!("{stem}{suffix} ({n}){dotted}"),
        };
        let path = dir.join(name);
        if std::fs::symlink_metadata(&path).is_err()
            && std::fs::symlink_metadata(part_path(&path)).is_err()
        {
            return path;
        }
        n += 1;
    }
}

/// Dossier des données de l'application (références, mémoires…) : `MULTITOOL_DATA_DIR` (donné par l'application en mode portable)
/// s'il existe, sinon `%LOCALAPPDATA%\Multitool`, `~/Library/Application Support/Multitool` ou `$XDG_DATA_HOME/multitool`
/// (`~/.local/share/multitool`) ; à défaut de tout cela, un dossier `Multitool` dans le dossier temporaire.
pub(crate) fn data_dir() -> std::path::PathBuf {
    data_dir_from(&|name| {
        std::env::var_os(name)
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
    })
}

/// Même choix, avec une fonction qui lit les variables d'environnement (pour l'essayer sans toucher à l'environnement).
pub(crate) fn data_dir_from(
    var: &dyn Fn(&str) -> Option<std::path::PathBuf>,
) -> std::path::PathBuf {
    if let Some(dir) = var("MULTITOOL_DATA_DIR") {
        return dir;
    }
    let found = if cfg!(windows) {
        var("LOCALAPPDATA").map(|p| p.join("Multitool"))
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|p| {
            p.join("Library")
                .join("Application Support")
                .join("Multitool")
        })
    } else {
        var("XDG_DATA_HOME")
            .or_else(|| var("HOME").map(|p| p.join(".local").join("share")))
            .map(|p| p.join("multitool"))
    };
    found.unwrap_or_else(|| std::env::temp_dir().join("Multitool"))
}

/// Retire le préfixe « \\?\ » que Windows ajoute aux chemins canoniques (les points de montage n'en ont pas).
pub(crate) fn without_verbatim_prefix(path: std::path::PathBuf) -> std::path::PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => std::path::PathBuf::from(rest),
        None => path,
    }
}

/// Décode les séquences `%XX` d'un texte d'adresse (`%20` → espace, `%C3%A9` → « é »). Le « + » reste un « + » (c'est le cas
/// des adresses `mailto:` et `tel:`), et une séquence incomplète ou invalide est laissée telle quelle.
pub(crate) fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let value = std::str::from_utf8(&bytes[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(value) = value {
                out.push(value);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::{hex, percent_decode};

    #[test]
    fn percent_sequences_are_decoded_and_the_rest_is_kept() {
        assert_eq!(percent_decode("Bonjour%20le%20monde"), "Bonjour le monde");
        assert_eq!(percent_decode("caf%C3%A9"), "café");
        assert_eq!(percent_decode("a+b"), "a+b");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%4"), "%4");
        assert_eq!(percent_decode("%zz%41"), "%zzA");
        assert_eq!(percent_decode("fin%41"), "finA");
    }

    #[test]
    fn bytes_are_written_in_lowercase_hexadecimal() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x0f, 0xde, 0xad]), "000fdead");
    }
}
