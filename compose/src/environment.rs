//! The ordered, platform-aware environment that dotenv and value resolution run
//! against.
//!
//! `neotales-env` publishes the platform rules this module uses and, since
//! `0.1.0`, an environment map of its own. This module keeps a local map on
//! purpose: `InterpolationValues` exposes infallible insertion, because the
//! dotenv loader has already validated every key it inserts, and an ordered
//! iterator that callers use without the backing container type becoming part of
//! the public surface. Its twin is `neotales-docker-bake`'s `environment` module:
//! the two crates must not depend on each other, and a shared crate holding this
//! type would have to be published for either to be publishable. Keep the two
//! copies in step.

use std::{borrow::Cow, collections::HashMap};

use indexmap::IndexMap;
pub use neotales_env::Platform;

/// An insertion-ordered environment which preserves the first selected key spelling.
///
/// On Windows, keys are compared ASCII case-insensitively and the spelling first
/// inserted wins, so `Path` and `PATH` are one entry. No constructor reads the
/// process environment: the values are the caller's.
///
/// A secondary index maps every key's platform-normalized spelling to the exact
/// spelling retained in the ordered map, so every lookup and insertion is
/// constant time rather than a scan over the entries. Iteration still follows
/// the ordered map, so order and redaction are unchanged.
#[derive(Clone, Eq, PartialEq)]
pub struct Environment {
    platform: Platform,
    values: IndexMap<String, String>,
    index: HashMap<String, String>,
}

/// Metadata-only `Debug`: the values are a caller's injected secrets, so only
/// the platform and the entry count are printed.
impl std::fmt::Debug for Environment {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Environment")
            .field("platform", &self.platform)
            .field("entries", &self.values.len())
            .finish_non_exhaustive()
    }
}

impl Environment {
    /// Creates an empty environment using the given platform's rules.
    #[must_use]
    pub fn new(platform: Platform) -> Self {
        Self {
            platform,
            values: IndexMap::new(),
            index: HashMap::new(),
        }
    }

    /// Returns the platform rules used for key comparison.
    #[must_use]
    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// Returns the value stored under `key`, or `None` when it is not set.
    ///
    /// The lookup follows the platform's case rules, so on Windows `path` finds
    /// an entry stored as `Path`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        let existing = self.index.get(&*normalize_key(self.platform, key))?;
        self.values.get(existing).map(String::as_str)
    }

    /// Sets `key` to `value`, returning whatever it held before.
    ///
    /// An existing entry keeps the spelling it was first inserted with, so this
    /// updates in place rather than adding a second entry under a differently
    /// capitalised name.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) -> Option<String> {
        let key = key.into();
        let value = value.into();
        if let Some(existing) = self
            .index
            .get(&*normalize_key(self.platform, &key))
            .cloned()
        {
            return self.values.insert(existing, value);
        }
        let normalized = normalize_key(self.platform, &key).into_owned();
        self.values.insert(key.clone(), value);
        self.index.insert(normalized, key);
        None
    }

    /// Removes `key`, returning its value when it was set.
    ///
    /// This is `shift_remove` rather than `swap_remove`, so the order of the
    /// remaining entries is preserved.
    pub fn remove(&mut self, key: &str) -> Option<String> {
        let existing = self.index.remove(&*normalize_key(self.platform, key))?;
        self.values.shift_remove(&existing)
    }

    /// Returns the entries in the order they were first inserted.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &str)> {
        self.values
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
    }

    /// Returns the keys in the order they were first inserted.
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &str> {
        self.values.keys().map(String::as_str)
    }

    /// Returns the number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns whether no entries were inserted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Returns the platform-normalized spelling of `key` used by the lookup index.
///
/// `Platform` keeps its own comparison private, and these are the rules it
/// documents: Windows folds ASCII case, every other platform compares bytes. A
/// borrowed key costs nothing on Unix; only Windows allocates the folded form.
fn normalize_key(platform: Platform, key: &str) -> Cow<'_, str> {
    match platform {
        Platform::Windows => Cow::Owned(key.to_ascii_lowercase()),
        // Unix compares bytes. `Platform` is `#[non_exhaustive]`, so a future
        // target also falls back to the stricter byte comparison, where two
        // spellings are two keys. That can only under-merge, never silently
        // conflate two distinct names.
        _ => Cow::Borrowed(key),
    }
}
