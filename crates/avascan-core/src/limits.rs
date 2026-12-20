//! Caps on what the network can make AvaScan remember. Every record comes
//! from packets that anyone on the link can forge, so nothing may grow without bound.

use std::collections::{BTreeMap, BTreeSet};

/// Most records one table keeps.
pub const MAX_RECORDS: usize = 8192;
/// Most entries of a set kept inside one record, such as the sources of a group.
pub const MAX_MEMBERS: usize = 1024;
/// Longest text kept from one field of a packet or an answer.
pub const MAX_TEXT: usize = 512;

/// A table that stops taking new records once it is full.
pub trait Capped<K> {
    /// Whether `key` is already present or there is room for it.
    fn admits(&self, key: &K) -> bool;
}

impl<K: Ord, V> Capped<K> for BTreeMap<K, V> {
    fn admits(&self, key: &K) -> bool {
        self.len() < MAX_RECORDS || self.contains_key(key)
    }
}

/// A set that stops growing once it is full.
pub trait CappedSet<T> {
    fn insert_capped(&mut self, value: T);
}

impl<T: Ord> CappedSet<T> for BTreeSet<T> {
    fn insert_capped(&mut self, value: T) {
        if self.len() < MAX_MEMBERS {
            self.insert(value);
        }
    }
}

/// Cuts a text from the network to [`MAX_TEXT`].
pub fn text(value: impl Into<String>) -> String {
    crate::util::truncate(value.into(), MAX_TEXT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_tables_keep_what_they_have() {
        let mut table: BTreeMap<usize, ()> = (0..MAX_RECORDS).map(|i| (i, ())).collect();
        assert!(table.admits(&0));
        assert!(!table.admits(&MAX_RECORDS));
        table.remove(&0);
        assert!(table.admits(&MAX_RECORDS));

        let mut set: BTreeSet<usize> = (0..MAX_MEMBERS).collect();
        set.insert_capped(MAX_MEMBERS);
        assert_eq!(set.len(), MAX_MEMBERS);
    }
}
