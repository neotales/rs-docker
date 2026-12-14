//! Explicit dotenv loading through the repository-native parser.

use std::{fmt, fs::File, io::Read, path::Path};

use neotales_dotenv::{Document, Node, QuoteStyle};

/// The source-retaining dotenv document type, re-exported so a caller can name
/// it without depending on `neotales-dotenv` directly.
pub use neotales_dotenv::Document as DotenvDocument;

use crate::{
    ComposeError,
    model::is_valid_environment_key,
    policy::{
        DotenvPolicy, DotenvPrecedence, InterpolationValues, InvalidDotenvNodePolicy,
        InvalidEnvironmentKeyPolicy,
    },
    resolver,
};

/// Maximum size accepted for one explicit dotenv source.
pub const MAX_DOTENV_BYTES: usize = 1024 * 1024;

/// Maximum aggregate expanded bytes one dotenv source may materialize.
///
/// A source under [`MAX_DOTENV_BYTES`] can still expand each assignment into a
/// much larger value through interpolation, so the bytes actually selected are
/// bounded separately and charged before an assignment is inserted.
pub const MAX_DOTENV_EXPANDED_BYTES: usize = 16 * 1024 * 1024;

/// One caller-supplied dotenv document and its diagnostic name.
#[derive(Clone, Eq, PartialEq)]
pub struct DotenvSource {
    path: String,
    source: String,
}

/// Metadata-only `Debug`: the source text is a caller's secret material.
impl fmt::Debug for DotenvSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DotenvSource")
            .field("path", &self.path)
            .field("source_len", &self.source.len())
            .finish()
    }
}

impl DotenvSource {
    /// Creates one named in-memory dotenv source.
    #[must_use]
    pub fn new(path: impl Into<String>, source: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            source: source.into(),
        }
    }

    /// Returns the caller-supplied source name.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Returns the exact source text.
    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }
}

/// Policy and cooperative cancellation for explicit dotenv loading.
#[derive(Clone, Copy, Default)]
pub struct DotenvOptions<'a> {
    /// Repository-owned parsing and precedence policy.
    pub policy: DotenvPolicy,
    /// Optional callback checked before and between document nodes.
    pub is_cancelled: Option<&'a dyn Fn() -> bool>,
}

impl<'a> DotenvOptions<'a> {
    /// Creates default rejection and injected-value precedence policies.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns these options with a different dotenv policy.
    #[must_use]
    pub const fn with_policy(mut self, policy: DotenvPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Returns these options with one cooperative cancellation callback.
    #[must_use]
    pub const fn with_cancellation(mut self, callback: &'a dyn Fn() -> bool) -> Self {
        self.is_cancelled = Some(callback);
        self
    }
}

impl fmt::Debug for DotenvOptions<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DotenvOptions")
            .field("policy", &self.policy)
            .field("has_cancellation", &self.is_cancelled.is_some())
            .finish()
    }
}

/// A parsed source document and the ordered values selected from it.
#[derive(Clone, Eq, PartialEq)]
pub struct LoadedDotenv {
    document: Document,
    values: InterpolationValues,
}

/// Metadata-only `Debug`: the source text and selected values are a caller's
/// secret material, so neither is printed.
impl fmt::Debug for LoadedDotenv {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoadedDotenv")
            .field("source_len", &self.document.source().len())
            .field("nodes", &self.document.nodes().count())
            .field("values", &self.values.len())
            .finish()
    }
}

impl LoadedDotenv {
    /// Returns the source-preserving parser document, including invalid nodes.
    #[must_use]
    pub const fn document(&self) -> &Document {
        &self.document
    }

    /// Returns the exact dotenv source text.
    #[must_use]
    pub fn source(&self) -> &str {
        self.document.source()
    }

    /// Returns ordered, platform-aware values selected by policy.
    #[must_use]
    pub const fn values(&self) -> &InterpolationValues {
        &self.values
    }

    /// Consumes the result into its source document and selected values.
    #[must_use]
    pub fn into_parts(self) -> (Document, InterpolationValues) {
        (self.document, self.values)
    }
}

/// Parses one explicit dotenv source into ordered Compose interpolation values.
///
/// The source-retaining document is parsed by `neotales-dotenv`. This function
/// only applies Compose-owned key, invalid-node, interpolation, and precedence
/// policy. It never opens a path or reads process state. A leading UTF-8
/// byte-order mark is an encoding signature rather than part of the first key,
/// and the parser drops exactly one; the retained source text is unchanged.
///
/// # Examples
///
/// ```
/// use neotales_docker_compose::{DotenvOptions, load_dotenv};
///
/// let loaded = load_dotenv("ROOT=compose\n", "example.env", DotenvOptions::default())?;
/// assert_eq!(loaded.values().get("ROOT"), Some("compose"));
///
/// let rejected = load_dotenv("not-an-assignment\n", "bad.env", DotenvOptions::default());
/// assert!(rejected.is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Returns a repository-owned error for an oversized source, cancellation,
/// malformed nodes, invalid keys, or rejected interpolation.
pub fn load_dotenv(
    source: &str,
    path: &str,
    options: DotenvOptions<'_>,
) -> Result<LoadedDotenv, ComposeError> {
    let values = InterpolationValues::with_platform(options.policy.platform);
    load_dotenv_with_values(source, path, &values, options)
}

/// Parses one explicit dotenv source over caller-owned ordered values.
///
/// The supplied values retain their own platform rules;
/// [`DotenvPolicy::platform`] is used by [`load_dotenv`] when no base is given.
/// Later assignments and sources use [`DotenvPrecedence::LastWins`]. With
/// [`DotenvPrecedence::InjectedWins`], existing caller values are protected while
/// later dotenv assignments and sources still replace earlier dotenv values.
///
/// # Errors
///
/// Returns a repository-owned error for an oversized source, cancellation,
/// malformed nodes, invalid keys, or rejected interpolation.
pub fn load_dotenv_with_values(
    source: &str,
    path: &str,
    values: &InterpolationValues,
    options: DotenvOptions<'_>,
) -> Result<LoadedDotenv, ComposeError> {
    parse_dotenv_source(source, path, values, values, options)
}

/// Combines named in-memory dotenv sources in caller-provided precedence order.
///
/// # Errors
///
/// Returns the first invalid source, key, interpolation, size, or cancellation
/// error. No source path is opened by this function.
pub fn load_dotenv_sources(
    sources: &[DotenvSource],
    values: &InterpolationValues,
    options: DotenvOptions<'_>,
) -> Result<InterpolationValues, ComposeError> {
    check_cancelled(options.is_cancelled, "$")?;
    let mut selected = values.clone();
    for source in sources {
        let loaded =
            parse_dotenv_source(source.source(), source.path(), &selected, values, options)?;
        selected = loaded.into_parts().1;
    }
    Ok(selected)
}

/// Reads and parses one caller-selected dotenv path.
///
/// This is the only dotenv file operation in this crate. There is no implicit
/// `.env` lookup and no process-environment fallback. A leading UTF-8
/// byte-order mark is an encoding signature the parser drops, because the file
/// this most often reads was last saved by an editor on the same Windows host
/// that runs the daemon, and Notepad has written one by default since Windows
/// 10 1903.
///
/// # Errors
///
/// Returns a repository-owned I/O, UTF-8, size, parse-policy, key,
/// interpolation, or cancellation error.
pub fn load_dotenv_path(
    path: impl AsRef<Path>,
    options: DotenvOptions<'_>,
) -> Result<LoadedDotenv, ComposeError> {
    let path = path.as_ref();
    let display_path = path.display().to_string();
    check_cancelled(options.is_cancelled, &display_path)?;
    let mut file = File::open(path).map_err(|error| {
        ComposeError::new(
            "compose_dotenv_io",
            format!("could not open dotenv source: {error}"),
            Some(display_path.clone()),
            "$.dotenv",
        )
    })?;
    let mut bytes = Vec::new();
    file.by_ref()
        .take((MAX_DOTENV_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ComposeError::new(
                "compose_dotenv_io",
                format!("could not read dotenv source: {error}"),
                Some(display_path.clone()),
                "$.dotenv",
            )
        })?;
    if bytes.len() > MAX_DOTENV_BYTES {
        return Err(ComposeError::new(
            "compose_dotenv_too_large",
            format!("dotenv source exceeds the {MAX_DOTENV_BYTES}-byte limit"),
            Some(display_path),
            "$.dotenv",
        ));
    }
    check_cancelled(options.is_cancelled, &display_path)?;
    let source = std::str::from_utf8(&bytes).map_err(|error| {
        ComposeError::new(
            "compose_dotenv_encoding",
            format!("dotenv source is not UTF-8: {error}"),
            Some(display_path.clone()),
            "$.dotenv",
        )
    })?;
    load_dotenv(source, &display_path, options)
}

fn parse_dotenv_source(
    source: &str,
    path: &str,
    values: &InterpolationValues,
    protected: &InterpolationValues,
    options: DotenvOptions<'_>,
) -> Result<LoadedDotenv, ComposeError> {
    check_cancelled(options.is_cancelled, path)?;
    if source.len() > MAX_DOTENV_BYTES {
        return Err(ComposeError::new(
            "compose_dotenv_too_large",
            format!("dotenv source exceeds the {MAX_DOTENV_BYTES}-byte limit"),
            Some(path.to_owned()),
            "$.dotenv",
        ));
    }

    // A leading byte-order mark is an encoding signature, not content.
    // `neotales-dotenv 0.1` drops exactly one leading mark while parsing and
    // retains the original bytes in `Document::source`, so the loader does not
    // strip it a second time here: a `PASSWORD` re-spelled as `ASSWORD` by a
    // double strip would be a missing secret rather than an error. A second
    // mark stays content and still fails key validation.
    let document = neotales_dotenv::parse(source);
    let mut selected = values.clone();
    materialize_document(&document, path, &mut selected, protected, options)?;
    Ok(LoadedDotenv {
        document,
        values: selected,
    })
}

fn materialize_document(
    document: &Document,
    path: &str,
    values: &mut InterpolationValues,
    protected: &InterpolationValues,
    options: DotenvOptions<'_>,
) -> Result<(), ComposeError> {
    let mut expanded_bytes = 0_usize;
    for node in document.nodes() {
        check_cancelled(options.is_cancelled, path)?;
        let Node::Assignment(assignment) = node else {
            if let Node::Invalid(diagnostic) = node
                && options.policy.invalid_nodes == InvalidDotenvNodePolicy::Reject
            {
                return Err(ComposeError::new(
                    "compose_invalid_dotenv_node",
                    diagnostic.kind().to_string(),
                    Some(path.to_owned()),
                    format!("$.dotenv[{}]", diagnostic.span().start_line),
                ));
            }
            continue;
        };

        if !is_valid_environment_key(assignment.key()) {
            if options.policy.invalid_keys == InvalidEnvironmentKeyPolicy::Reject {
                return Err(ComposeError::new(
                    "compose_invalid_environment_name",
                    format!(
                        "invalid environment key '{}' in dotenv source",
                        assignment.key()
                    ),
                    Some(path.to_owned()),
                    format!("$.dotenv[{}].key", assignment.span().start_line),
                ));
            }
            continue;
        }

        if options.policy.precedence == DotenvPrecedence::InjectedWins
            && protected.get(assignment.key()).is_some()
        {
            continue;
        }

        // `QuoteStyle` is `#[non_exhaustive]`. An unknown future style is
        // treated as a literal: the exact decoded text, with no interpolation,
        // which cannot invent a value from a syntax this crate does not know.
        let quote = assignment.quote();
        let interpolated = matches!(quote, QuoteStyle::Unquoted | QuoteStyle::Double);
        let key = assignment.key();
        let raw_value = assignment.value();
        // What is left of the aggregate budget after this entry's key. The
        // value is charged against it *before* it is expanded or copied, so a
        // source of many assignments can never materialize more than the limit
        // by doing it one small value at a time.
        let remaining = MAX_DOTENV_EXPANDED_BYTES
            .checked_sub(expanded_bytes)
            .and_then(|remaining| remaining.checked_sub(key.len()))
            .ok_or_else(|| expanded_limit(path))?;
        let value = if interpolated {
            // The interpolation is bounded by the remaining budget, so its
            // output cannot push the source past the limit; the check inside
            // the expansion refuses before each append.
            let mut budget = remaining;
            resolver::interpolate_with_budget(
                raw_value,
                values,
                options.policy.interpolation,
                &format!("$.dotenv[{}].value", assignment.span().start_line),
                &mut budget,
            )
            .map_err(|error| {
                // The interpolation's own limit *is* this source's aggregate
                // limit here, because the expansion was given only what is left
                // of it. Report it as the dotenv limit the caller documents.
                if error.code() == "compose_interpolation_limit" {
                    return expanded_limit(path);
                }
                ComposeError::new(
                    error.code(),
                    error.message(),
                    Some(path.to_owned()),
                    format!("$.dotenv[{}].value", assignment.span().start_line),
                )
            })?
        } else {
            // No expansion: the exact text is the value, and it is measured
            // before it is copied.
            if raw_value.len() > remaining {
                return Err(expanded_limit(path));
            }
            raw_value.to_owned()
        };
        // The expanded entry is charged before it is inserted. The interpolation
        // itself is bounded, but a source of many assignments would still
        // materialize their sum; the aggregate check happens before the value is
        // cloned into the map.
        expanded_bytes = expanded_bytes
            .checked_add(key.len() + value.len())
            .filter(|bytes| *bytes <= MAX_DOTENV_EXPANDED_BYTES)
            .ok_or_else(|| expanded_limit(path))?;
        let _ = values.insert(key.to_owned(), value);
    }
    Ok(())
}

/// Reports a dotenv source whose selected values would exceed the aggregate
/// limit.
fn expanded_limit(path: &str) -> ComposeError {
    ComposeError::new(
        "compose_dotenv_too_large",
        format!("dotenv source expands beyond the {MAX_DOTENV_EXPANDED_BYTES}-byte limit"),
        Some(path.to_owned()),
        "$.dotenv",
    )
}

/// Rejects the load when the caller's cancellation flag is set.
fn check_cancelled(
    is_cancelled: Option<&dyn Fn() -> bool>,
    path: &str,
) -> Result<(), ComposeError> {
    if is_cancelled.is_some_and(|is_cancelled| is_cancelled()) {
        return Err(ComposeError::new(
            "compose_cancelled",
            "dotenv loading was cancelled",
            Some(path.to_owned()),
            "$.dotenv",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{DotenvOptions, load_dotenv, load_dotenv_path};

    /// A file a Windows editor saved loads.
    ///
    /// Measured before the fix, on Linux, with the very same bytes: the document
    /// parsed and then `compose_invalid_environment_name` rejected the file for
    /// "invalid environment key 'U+FEFFKEY'". Nothing about that failure is
    /// platform-specific, which is why this is a plain test here rather than a
    /// gated one — the host only decides how likely the file is to be written,
    /// not whether the bytes parse.
    #[test]
    fn a_utf8_byte_order_mark_is_not_the_first_character_of_the_first_key() {
        let loaded = load_dotenv(
            "\u{feff}KEY=value\nSECOND=2\n",
            "app.env",
            DotenvOptions::default(),
        )
        .expect("a BOM-prefixed .env loads");
        assert_eq!(loaded.values().get("KEY"), Some("value"));
        assert_eq!(loaded.values().get("SECOND"), Some("2"));
        // The mark is an encoding signature and the parser drops it before the
        // first key; the retained source text keeps the original bytes.
        assert_eq!(loaded.source(), "\u{feff}KEY=value\nSECOND=2\n");
    }

    /// The same file read from disk, which is where the bytes actually arrive.
    ///
    /// The path is the only file operation in this crate, so this is the case
    /// that has to work; the in-memory test above is the same code with the
    /// bytes handed over directly.
    #[test]
    fn a_saved_file_with_a_byte_order_mark_loads_from_disk() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("app.env");
        std::fs::write(&path, "\u{feff}KEY=value\n").expect("the file is written");
        let loaded = load_dotenv_path(&path, DotenvOptions::default())
            .expect("a BOM-prefixed file on disk loads");
        assert_eq!(loaded.values().get("KEY"), Some("value"));
    }

    /// Exactly one mark is dropped, and a second one is still an invalid key.
    ///
    /// The alternative — stripping every leading mark — would quietly rename a
    /// key, and a renamed key is a missing secret rather than an error.
    #[test]
    fn a_second_byte_order_mark_is_content_and_still_fails() {
        let error = load_dotenv(
            "\u{feff}\u{feff}KEY=value\n",
            "app.env",
            DotenvOptions::default(),
        )
        .expect_err("only the encoding mark is dropped");
        assert_eq!(error.code(), "compose_invalid_environment_name");
    }

    /// A file with no mark is untouched.
    #[test]
    fn a_source_without_a_byte_order_mark_is_returned_exactly() {
        let source = "KEY=value\n# a comment\n";
        let loaded =
            load_dotenv(source, "app.env", DotenvOptions::default()).expect("a plain .env loads");
        assert_eq!(loaded.source(), source);
    }
}
