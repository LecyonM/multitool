//! Petites fonctions partagées par plusieurs utilitaires.

/// Octets en hexadécimal minuscule : `[0xde, 0xad]` → `"dead"`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
