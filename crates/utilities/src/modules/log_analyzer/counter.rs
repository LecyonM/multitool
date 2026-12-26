//! Compteur de valeurs distinctes à taille bornée : un journal attaqué peut contenir des millions d'adresses ou de chemins différents.

use std::collections::HashMap;

/// Nombre maximal de valeurs distinctes suivies par compteur.
pub const MAX_KEYS: usize = 200_000;

pub struct Counter {
    map: HashMap<String, u64>,
    cap: usize,
    /// Occurrences d'une valeur nouvelle arrivée alors que le compteur était plein.
    pub overflow: u64,
}

impl Counter {
    pub fn new() -> Counter {
        Counter::with_cap(MAX_KEYS)
    }

    pub fn with_cap(cap: usize) -> Counter {
        Counter { map: HashMap::new(), cap, overflow: 0 }
    }

    pub fn add(&mut self, key: &str) {
        if let Some(n) = self.map.get_mut(key) {
            *n += 1;
        } else if self.map.len() < self.cap {
            self.map.insert(key.to_string(), 1);
        } else {
            self.overflow += 1;
        }
    }

    pub fn get(&self, key: &str) -> u64 {
        self.map.get(key).copied().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg(test)]
    pub fn total(&self) -> u64 {
        self.map.values().sum::<u64>() + self.overflow
    }

    /// Les `n` valeurs les plus fréquentes ; à égalité, l'ordre alphabétique (résultat toujours le même).
    pub fn top(&self, n: usize) -> Vec<(&str, u64)> {
        let mut all: Vec<(&str, u64)> = self.map.iter().map(|(k, v)| (k.as_str(), *v)).collect();
        all.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        all.truncate(n);
        all
    }
}

impl Default for Counter {
    fn default() -> Self {
        Counter::new()
    }
}

/// Table de statistiques par clé (adresse), elle aussi bornée.
pub struct Table<V> {
    map: HashMap<String, V>,
    cap: usize,
    pub overflow: u64,
}

impl<V: Default> Table<V> {
    pub fn new() -> Table<V> {
        Table::with_cap(MAX_KEYS)
    }

    pub fn with_cap(cap: usize) -> Table<V> {
        Table { map: HashMap::new(), cap, overflow: 0 }
    }

    /// Entrée de `key`, créée au besoin ; `None` si la table est pleine et que la clé est nouvelle.
    pub fn entry(&mut self, key: &str) -> Option<&mut V> {
        if !self.map.contains_key(key) {
            if self.map.len() >= self.cap {
                self.overflow += 1;
                return None;
            }
            self.map.insert(key.to_string(), V::default());
        }
        self.map.get_mut(key)
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        self.map.get(key)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &V)> {
        self.map.iter()
    }
}

impl<V: Default> Default for Table<V> {
    fn default() -> Self {
        Table::new()
    }
}
