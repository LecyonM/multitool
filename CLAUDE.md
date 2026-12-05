# Multitool : consignes de travail

- À **chaque nouvelle tâche ou modification du code**, ajouter une entrée datée (la plus récente en premier) dans `CHANGELOG.md`
  et corriger la documentation concernée : `README.md` (tableau des outils, nombre d'outils), `docs/outils.md`,
  `docs/installation.md`, `docs/utilisation.md`, `docs/developpement.md` (structure, liste des identifiants).
  Le README reste une page d'accueil courte : le détail va dans `docs/`.
- Ajouter un utilitaire = créer un fichier dans `crates/utilities/src/modules/` (voir `docs/developpement.md`). Rien d'autre à modifier.
- **Ne jamais ajouter un utilitaire de sa propre initiative** : demander d'abord l'avis de l'utilisateur (consigne explicite).
- Interface et README en français.
- Avant de livrer : `cargo test`, `cargo fmt --all --check` et `cargo clippy --workspace --all-targets`.
