//! Langue de l'interface et traduction des textes produits par le moteur.
//!
//! Le français est la langue d'origine : tous les textes du code sont écrits en français, et chaque texte
//! visible par l'utilisateur est accompagné de son équivalent anglais **à l'endroit où il est produit** :
//!
//! - [`tr`] choisit entre deux textes fixes (`tr("Ouvert", "Open")`), sans copie ;
//! - [`tf!`](crate::tf) fait la même chose pour un texte construit avec `format!`
//!   (`tf!("{n} ports ouverts", "{n} open ports")`). Les deux versions sont vérifiées par le compilateur, comme
//!   n'importe quel `format!`.
//!
//! La langue courante est réglée une fois pour toutes par l'application ([`set_lang`]) ; un thread peut la
//! remplacer pour la durée d'un appel ([`with_lang`]) : c'est ce que font les surveillances (chacune garde la langue
//! dans laquelle elle a été créée, pour que ses libellés ne changent pas sous elle) et les tests.

use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

/// Langues proposées.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Lang {
    /// Français (langue d'origine, par défaut).
    #[default]
    Fr,
    /// Anglais.
    En,
}

impl Lang {
    /// Code court (`fr`, `en`), tel qu'il est mémorisé et échangé avec l'interface.
    pub fn code(self) -> &'static str {
        match self {
            Lang::Fr => "fr",
            Lang::En => "en",
        }
    }

    /// Lit un code de langue : `fr`, `fr-FR`, `EN`, `en_US`… Les autres langues ne sont pas gérées (`None`).
    pub fn from_code(code: &str) -> Option<Lang> {
        let code = code.trim().to_lowercase();
        let main = code.split(['-', '_', '.']).next().unwrap_or("");
        match main {
            "fr" => Some(Lang::Fr),
            "en" => Some(Lang::En),
            _ => None,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Lang::Fr => 0,
            Lang::En => 1,
        }
    }

    fn from_u8(value: u8) -> Lang {
        if value == 1 {
            Lang::En
        } else {
            Lang::Fr
        }
    }
}

static GLOBAL: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// Langue imposée à ce thread (prioritaire sur la langue générale).
    static LOCAL: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// Langue en vigueur pour le thread courant.
pub fn lang() -> Lang {
    LOCAL
        .with(Cell::get)
        .unwrap_or_else(|| Lang::from_u8(GLOBAL.load(Ordering::Relaxed)))
}

/// Règle la langue générale (celle de l'interface).
pub fn set_lang(lang: Lang) {
    GLOBAL.store(lang.to_u8(), Ordering::Relaxed);
}

/// Vrai quand les textes doivent être en anglais.
pub fn is_en() -> bool {
    lang() == Lang::En
}

/// Exécute `action` avec `lang` comme langue du thread courant, puis rétablit la précédente (même en cas de panique).
pub fn with_lang<T>(lang: Lang, action: impl FnOnce() -> T) -> T {
    struct Restore(Option<Lang>);
    impl Drop for Restore {
        fn drop(&mut self) {
            LOCAL.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(LOCAL.with(|cell| cell.replace(Some(lang))));
    action()
}

/// Le texte fixe de la langue courante : `tr("Ouvert", "Open")`.
pub fn tr(fr: &'static str, en: &'static str) -> &'static str {
    if is_en() {
        en
    } else {
        fr
    }
}

/// Met un nombre déjà écrit avec un point décimal (`1.5`) à la mode de la langue courante : « 1,5 » en français,
/// « 1.5 » en anglais.
pub trait LocalDecimal {
    /// Le texte avec la virgule décimale française, ou tel quel en anglais.
    fn local_decimal(&self) -> String;
}

impl LocalDecimal for str {
    fn local_decimal(&self) -> String {
        if is_en() {
            self.to_string()
        } else {
            self.replace('.', ",")
        }
    }
}

/// Construit un texte avec `format!` dans la langue courante : `tf!("{n} ports", "{n} ports", n = 3)`.
///
/// Les deux modèles reçoivent les mêmes arguments ; chacun est vérifié par le compilateur.
#[macro_export]
macro_rules! tf {
    ($fr:literal, $en:literal $(, $($args:tt)*)?) => {
        if $crate::i18n::is_en() {
            format!($en $(, $($args)*)?)
        } else {
            format!($fr $(, $($args)*)?)
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_read_loosely() {
        assert_eq!(Lang::from_code("fr"), Some(Lang::Fr));
        assert_eq!(Lang::from_code("fr-FR"), Some(Lang::Fr));
        assert_eq!(Lang::from_code(" EN_us "), Some(Lang::En));
        assert_eq!(Lang::from_code("en-GB"), Some(Lang::En));
        assert_eq!(Lang::from_code("de"), None);
        assert_eq!(Lang::from_code(""), None);
        assert_eq!(Lang::Fr.code(), "fr");
        assert_eq!(Lang::En.code(), "en");
    }

    #[test]
    fn a_thread_can_override_the_language_and_gets_it_back() {
        assert_eq!(tr("Ouvert", "Open"), "Ouvert");
        with_lang(Lang::En, || {
            assert!(is_en());
            assert_eq!(tr("Ouvert", "Open"), "Open");
            // Les appels imbriqués rétablissent chacun la langue précédente.
            with_lang(Lang::Fr, || assert_eq!(tr("Ouvert", "Open"), "Ouvert"));
            assert_eq!(tr("Ouvert", "Open"), "Open");
        });
        assert_eq!(lang(), Lang::Fr);
    }

    #[test]
    fn the_override_is_restored_after_a_panic() {
        let result = std::panic::catch_unwind(|| with_lang(Lang::En, || panic!("boum")));
        assert!(result.is_err());
        assert_eq!(lang(), Lang::Fr);
    }

    #[test]
    fn the_override_belongs_to_the_thread_only() {
        with_lang(Lang::En, || {
            let other = std::thread::spawn(lang).join().unwrap();
            assert_eq!(other, Lang::Fr);
            assert_eq!(lang(), Lang::En);
        });
    }

    #[test]
    fn decimals_follow_the_language() {
        assert_eq!("1.5 Mo".local_decimal(), "1,5 Mo");
        assert_eq!(with_lang(Lang::En, || "1.5 MB".local_decimal()), "1.5 MB");
        assert_eq!(format!("{:.1} s", 2.25).local_decimal(), "2,2 s");
    }

    #[test]
    fn formatted_texts_follow_the_language_and_keep_captures_and_named_arguments() {
        let count = 3;
        let fr = tf!(
            "{count} ports ouverts sur {host}",
            "{count} open ports on {host}",
            host = "a"
        );
        assert_eq!(fr, "3 ports ouverts sur a");
        let en = with_lang(Lang::En, || {
            tf!(
                "{count} ports ouverts sur {}",
                "{count} open ports on {}",
                "b"
            )
        });
        assert_eq!(en, "3 open ports on b");
        // Sans argument.
        assert_eq!(with_lang(Lang::En, || tf!("Rien", "Nothing")), "Nothing");
        // Chaque version peut ordonner les arguments à sa façon.
        let ordered = with_lang(Lang::En, || tf!("{} puis {}", "{1} after {0}", "a", "b"));
        assert_eq!(ordered, "b after a");
    }
}
