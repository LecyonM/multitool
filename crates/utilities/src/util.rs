//! Petites fonctions partagées par plusieurs utilitaires.

/// Octets en hexadécimal minuscule : `[0xde, 0xad]` → `"dead"`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::hex;

    #[test]
    fn bytes_are_written_in_lowercase_hexadecimal() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x0f, 0xde, 0xad]), "000fdead");
    }
}
