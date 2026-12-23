//! Lancement de programmes externes.
//!
//! Plusieurs utilitaires s'appuient sur des commandes du système (`ping`, `arp`, `netstat`, `powershell`…).
//! Sous Windows, lancer un programme console depuis une application graphique ouvre une fenêtre noire
//! qui clignote : tout le code passe donc par [`hidden_command`] plutôt que par `Command::new`.

use std::ffi::OsStr;
use std::process::Command;

/// Drapeau Windows `CREATE_NO_WINDOW` : le processus n'ouvre aucune console.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Crée une commande qui n'ouvre pas de fenêtre de console sous Windows (aucun effet ailleurs).
/// On la complète ensuite comme n'importe quelle [`Command`] (arguments, redirections…).
pub fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    // `mut` ne sert que sous Windows (voir ci-dessous).
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command
}

/// Lance `program` avec `args` et renvoie sa sortie standard en texte (`None` si la commande est introuvable).
/// Les accents des consoles Windows peuvent être abîmés : les appelants n'en extraient que des chiffres,
/// des adresses ou des mots-clés.
pub fn command_text(program: &str, args: &[&str]) -> Option<String> {
    let output = hidden_command(program).args(args).output().ok()?;
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_program_gives_none() {
        assert_eq!(command_text("programme-qui-n-existe-pas-xyz", &[]), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_output_of_a_command_is_returned_as_text() {
        assert_eq!(
            command_text("echo", &["bonjour"]).as_deref(),
            Some("bonjour\n")
        );
        assert!(hidden_command("true").status().unwrap().success());
    }
}
