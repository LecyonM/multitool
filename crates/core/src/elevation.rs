//! Droits administrateur : détection (Windows, Unix) du processus courant.

/// Vrai si Multitool tourne avec les droits administrateur (Windows : jeton élevé ; Unix : root).
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // `net session` n'aboutit que dans une session élevée : test simple, sans dépendance native.
        std::process::Command::new("net")
            .arg("session")
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).trim() == "0")
    }
}
