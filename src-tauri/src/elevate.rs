//! Relance de Multitool avec les droits administrateur (Windows : demande UAC).

use std::path::Path;

use multitool_core::i18n::tr;

/// Argument donné à l'instance relancée : elle attend que l'ancienne se ferme avant de prendre le verrou
/// « une seule instance » (sinon elle se croirait en double et transmettrait sa demande à l'ancienne).
pub const RELAUNCH_FLAG: &str = "--relaunched";

/// Commande qui relance `exe` en administrateur : `Start-Process -Verb RunAs` fait apparaître la demande UAC.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn relaunch_command(exe: &Path) -> (String, Vec<String>) {
    let path = exe.display().to_string().replace('\'', "''");
    (
        "powershell".to_string(),
        vec![
            "-NoProfile".into(),
            "-WindowStyle".into(),
            "Hidden".into(),
            "-Command".into(),
            format!("Start-Process -FilePath '{path}' -ArgumentList '{RELAUNCH_FLAG}' -Verb RunAs -ErrorAction Stop"),
        ],
    )
}

/// Lance la nouvelle instance en administrateur. `Ok` seulement si l'utilisateur a accepté la demande UAC ;
/// l'appelant ferme alors cette instance.
pub fn relaunch_as_admin() -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let exe = std::env::current_exe().map_err(|e| {
            multitool_core::tf!("Programme introuvable : {e}", "Program not found: {e}")
        })?;
        let (program, args) = relaunch_command(&exe);
        let status = std::process::Command::new(program)
            .args(args)
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .status()
            .map_err(|e| {
                multitool_core::tf!(
                    "Impossible de demander les droits administrateur : {e}",
                    "Unable to request administrator rights: {e}"
                )
            })?;
        if status.success() {
            Ok(())
        } else {
            Err(tr(
                "La demande de droits administrateur a été refusée ou annulée.",
                "The administrator-rights request was refused or cancelled.",
            )
            .into())
        }
    }
    #[cfg(not(windows))]
    {
        Err(tr(
            "La relance en administrateur n'existe que sous Windows.",
            "Relaunching as administrator only exists on Windows.",
        )
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_relaunch_asks_for_elevation_and_quotes_the_path() {
        let (program, args) = relaunch_command(Path::new(r"C:\Users\L'équipe\Multitool.exe"));
        assert_eq!(program, "powershell");
        let command = args.last().unwrap();
        assert!(command.contains("-Verb RunAs"));
        assert!(command.contains("L''équipe"), "{command}");
        assert!(command.contains("-ErrorAction Stop"));
        assert!(
            command.contains("-ArgumentList '--relaunched'"),
            "{command}"
        );
    }
}
