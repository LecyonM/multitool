//! Noyau de Multitool.
//!
//! Ce crate ne dépend d'aucune interface graphique : il définit uniquement le
//! contrat que doit respecter chaque utilitaire ([`Utility`]) et le registre
//! qui les regroupe ([`Registry`]).

mod elevation;
mod live;
mod process;
mod registry;
mod utility;
pub mod watch;

pub use elevation::is_elevated;
pub use live::{
    LiveChart, LiveDetail, LiveExport, LiveFeatures, LivePoll, LiveSection, LiveSession,
};
pub use process::{command_text, hidden_command};
pub use registry::{Registry, UtilityDescriptor};
pub use utility::{
    default_downloads_dir, format_size, ActionOutcome, Download, Entry, Field, FieldAction,
    FieldKind, Grid, Input, Matrix, Output, ProgressUpdate, ResultAction, SelectOption,
    SelectableRow, Selection, Treemap, TreemapNode, Utility, UtilityError, UtilityInfo,
};
