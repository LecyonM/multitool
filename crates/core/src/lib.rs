//! Noyau de Multitool.
//!
//! Ce crate ne dépend d'aucune interface graphique : il définit uniquement le
//! contrat que doit respecter chaque utilitaire ([`Utility`]) et le registre
//! qui les regroupe ([`Registry`]).

mod elevation;
pub mod i18n;
mod live;
mod process;
mod registry;
mod utility;
pub mod watch;

pub use elevation::is_elevated;
pub use i18n::{is_en, lang, set_lang, tr, with_lang, Lang};
pub use live::{
    LiveChart, LiveDetail, LiveExport, LiveFeatures, LivePoll, LiveSection, LiveSession, LiveWords,
};
pub use process::{command_text, hidden_command};
pub use registry::{category_label, Registry, UtilityDescriptor};
pub use utility::{
    default_downloads_dir, format_size, ActionOutcome, Download, Entry, Field, FieldAction,
    FieldKind, Grid, Input, Matrix, Output, Picture, PictureComparison, ProgressUpdate,
    ResultAction, SelectOption, SelectableRow, Selection, Treemap, TreemapNode, Utility,
    UtilityError, UtilityInfo,
};
