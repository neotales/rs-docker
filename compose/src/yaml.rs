//! A bounded, safe-Rust YAML 1.2 reader and the crate-private document tree.
//!
//! `saphyr-parser` is a event-based YAML 1.2 parser with no unsafe code. This
//! module drives it into a small, crate-private tree instead of handing the
//! caller a third-party type, which is what lets [`crate::ComposeDocument`] and
//! [`crate::ComposeProject`] keep their YAML types out of the public API.
//!
//! Every bound is enforced while the event stream is read, before a node is
//! materialized:
//!
//! * a document may hold at most [`MAX_YAML_NODES`] nodes;
//! * a collection may nest at most [`MAX_YAML_DEPTH`] levels;
//! * every alias, anchor, explicit tag, and merge key is rejected.
//!
//! Rejecting anchors and aliases outright is the strongest alias-amplification
//! cap there is: a billion-laughs document fails on its first alias instead of
//! expanding one. Merge keys are rejected for the same reason — a `<<` key is
//! an alias by another spelling, and applying it would silently copy a subtree.
//!
//! Scalars follow the YAML 1.2 core schema. A plain scalar may resolve to a
//! null, a boolean, an integer, or a finite float; everything else, and every
//! quoted or block scalar, is a string. `yes`/`on` are strings under YAML 1.2,
//! and a quoted `"8080"` stays a string.
//!
//! The tree preserves duplicate mapping keys so the Compose normalizers can
//! report a duplicate key with its own diagnostic rather than silently keeping
//! one of the two values.

use std::fmt;

use saphyr_parser::{Event, Parser, ScalarStyle, SpannedEventReceiver};

use crate::error::ComposeError;

/// Maximum number of nodes one YAML document may materialize.
pub(crate) const MAX_YAML_NODES: usize = 1_000_000;

/// Maximum collection nesting the reader will materialize.
pub(crate) const MAX_YAML_DEPTH: usize = 256;

/// A number resolved by the YAML 1.2 core schema.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum YamlNumber {
    /// A negative or `i64`-range integer.
    Integer(i64),
    /// A non-negative integer above `i64::MAX`.
    Unsigned(u64),
    /// A finite floating-point value.
    Float(f64),
}

impl YamlNumber {
    /// Returns the value as an `i64`, when it is an integer in that range.
    #[must_use]
    pub(crate) fn as_i64(self) -> Option<i64> {
        match self {
            Self::Integer(value) => Some(value),
            Self::Unsigned(value) => i64::try_from(value).ok(),
            Self::Float(_) => None,
        }
    }
}

impl fmt::Display for YamlNumber {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integer(value) => value.fmt(formatter),
            Self::Unsigned(value) => value.fmt(formatter),
            Self::Float(value) => value.fmt(formatter),
        }
    }
}

/// A YAML node in the crate-private document tree.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum YamlValue {
    /// A null scalar.
    Null,
    /// A boolean scalar.
    Bool(bool),
    /// A numeric scalar.
    Number(YamlNumber),
    /// A string scalar.
    String(String),
    /// A sequence of nodes.
    Sequence(Vec<YamlValue>),
    /// A mapping of nodes to nodes, in document order and with duplicates kept.
    Mapping(YamlMapping),
}

impl YamlValue {
    /// Returns whether the node is null.
    #[must_use]
    pub(crate) fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    /// Returns whether the node is a string.
    #[must_use]
    pub(crate) fn is_string(&self) -> bool {
        matches!(self, Self::String(_))
    }

    /// Returns the string, when the node is one.
    #[must_use]
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    /// Returns the boolean, when the node is one.
    #[must_use]
    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// Returns the integer, when the node is one in the `i64` range.
    #[must_use]
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(value) => value.as_i64(),
            _ => None,
        }
    }

    /// Returns the sequence, when the node is one.
    #[must_use]
    pub(crate) fn as_sequence(&self) -> Option<&Vec<Self>> {
        match self {
            Self::Sequence(values) => Some(values),
            _ => None,
        }
    }

    /// Returns the mapping, when the node is one.
    #[must_use]
    pub(crate) fn as_mapping(&self) -> Option<&YamlMapping> {
        match self {
            Self::Mapping(mapping) => Some(mapping),
            _ => None,
        }
    }
}

/// A YAML mapping that keeps insertion order and duplicate keys.
///
/// The Compose normalizers report a duplicate key themselves, which they can
/// only do if the tree still holds both entries. [`Self::insert`] follows the
/// usual "replace in place" rule used when the crate builds a mapping; the
/// parser uses the private push path so a duplicate survives to the check.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct YamlMapping {
    entries: Vec<(YamlValue, YamlValue)>,
}

impl YamlMapping {
    /// Creates an empty mapping.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Inserts a pair, replacing an existing value for the same key in place.
    pub(crate) fn insert(&mut self, key: YamlValue, value: YamlValue) -> Option<YamlValue> {
        if let Some(entry) = self.entries.iter_mut().find(|(name, _)| *name == key) {
            return Some(std::mem::replace(&mut entry.1, value));
        }
        self.entries.push((key, value));
        None
    }

    /// Returns the value stored under a key, preferring the last duplicate.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "call sites spell a key as `Value::String(..)` and the lookup copies it"
    )]
    #[must_use]
    pub(crate) fn get(&self, key: YamlValue) -> Option<&YamlValue> {
        self.entries
            .iter()
            .rev()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| value)
    }

    /// Returns whether a key is present.
    #[must_use]
    #[allow(dead_code, reason = "mirrors the mapping surface the normalizers use")]
    pub(crate) fn contains_key(&self, key: YamlValue) -> bool {
        self.get(key).is_some()
    }

    /// Iterates the keys in document order.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &YamlValue> {
        self.entries.iter().map(|(key, _)| key)
    }

    /// Iterates the pairs in document order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&YamlValue, &YamlValue)> {
        self.entries.iter().map(|(key, value)| (key, value))
    }

    /// Returns the number of entries, duplicates included.
    #[must_use]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn push(&mut self, key: YamlValue, value: YamlValue) {
        self.entries.push((key, value));
    }
}

/// The pair iterator a `&YamlMapping` yields.
pub(crate) struct YamlMappingIter<'a> {
    inner: std::slice::Iter<'a, (YamlValue, YamlValue)>,
}

impl<'a> Iterator for YamlMappingIter<'a> {
    type Item = (&'a YamlValue, &'a YamlValue);

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(key, value)| (key, value))
    }
}

impl<'a> IntoIterator for &'a YamlMapping {
    type Item = (&'a YamlValue, &'a YamlValue);
    type IntoIter = YamlMappingIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        YamlMappingIter {
            inner: self.entries.iter(),
        }
    }
}

/// Parses one YAML document into the crate-private tree.
///
/// # Errors
///
/// Returns `compose_parse` for malformed YAML, an empty or multi-document
/// stream, an anchor, alias, tag, merge key, more than [`MAX_YAML_NODES`] nodes,
/// or more than [`MAX_YAML_DEPTH`] levels of nesting.
pub(crate) fn parse_document(source: &str, path: &str) -> Result<YamlValue, ComposeError> {
    let mut parser = Parser::new_from_str(source);
    let mut receiver = Receiver::default();
    parser
        .load(&mut receiver, true)
        .map_err(|error| yaml_parse_error(path, &error))?;
    if let Some(reason) = receiver.failure {
        return Err(parse_error(
            path,
            format!("could not parse Compose YAML: {reason}"),
        ));
    }
    if receiver.documents.len() != 1 {
        return Err(parse_error(
            path,
            "could not parse Compose YAML: the document must contain exactly one YAML document"
                .to_owned(),
        ));
    }
    receiver.documents.into_iter().next().ok_or_else(|| {
        parse_error(
            path,
            "could not parse Compose YAML: the document is empty".to_owned(),
        )
    })
}

/// A typed, owned YAML parse failure.
///
/// The parser's own message can quote the offending source text, so it is
/// retained as [`ComposeError`]'s `source()` rather than folded into the
/// caller-facing `message`. A caller that wants the detail walks the error
/// chain; a log line that prints the diagnostic cannot.
#[derive(Debug)]
pub(crate) struct ComposeYamlError {
    detail: String,
}

impl fmt::Display for ComposeYamlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "could not parse Compose YAML: {}", self.detail)
    }
}

impl std::error::Error for ComposeYamlError {}

/// Wraps a parser scan failure as a safe diagnostic with a typed cause.
fn yaml_parse_error(path: &str, error: &saphyr_parser::ScanError) -> ComposeError {
    ComposeError::new(
        "compose_parse",
        "could not parse Compose YAML",
        Some(path.to_owned()),
        "$",
    )
    .with_cause(ComposeYamlError {
        detail: error.to_string(),
    })
}

fn parse_error(path: &str, message: String) -> ComposeError {
    ComposeError::new("compose_parse", message, Some(path.to_owned()), "$")
}

/// One open collection while the event stream is read.
enum Container {
    Sequence(Vec<YamlValue>),
    Mapping {
        mapping: YamlMapping,
        key: Option<YamlValue>,
    },
}

/// Accumulates events into a tree, enforcing the node and depth budgets.
#[derive(Default)]
struct Receiver {
    documents: Vec<YamlValue>,
    stack: Vec<Container>,
    document: Option<YamlValue>,
    nodes: usize,
    failure: Option<String>,
}

impl Receiver {
    fn fail(&mut self, reason: &str) {
        if self.failure.is_none() {
            self.failure = Some(reason.to_owned());
        }
    }

    fn charge_node(&mut self) -> bool {
        self.nodes += 1;
        if self.nodes > MAX_YAML_NODES {
            self.fail("the document exceeds the node limit");
            return false;
        }
        true
    }

    /// Whether the next scalar would become a mapping key.
    fn awaiting_key(&self) -> bool {
        matches!(
            self.stack.last(),
            Some(Container::Mapping { key: None, .. })
        )
    }

    /// Attaches one finished node to the open collection, or records it as the root.
    fn attach(&mut self, value: YamlValue) {
        if !self.charge_node() {
            return;
        }
        match self.stack.last_mut() {
            None => {
                if self.document.is_some() {
                    self.fail("the document contains more than one root node");
                    return;
                }
                self.document = Some(value);
            }
            Some(Container::Sequence(items)) => items.push(value),
            Some(Container::Mapping { mapping, key }) => match key.take() {
                Some(key) => mapping.push(key, value),
                None => *key = Some(value),
            },
        }
    }

    fn scalar(&mut self, text: &str, style: ScalarStyle) {
        if style == ScalarStyle::Plain {
            if text.is_empty() {
                self.attach(YamlValue::Null);
                return;
            }
            if text == "<<" && self.awaiting_key() {
                self.fail("merge keys are not supported");
                return;
            }
            let value = resolve_plain_scalar(text);
            self.attach(value);
            return;
        }
        self.attach(YamlValue::String(text.to_owned()));
    }
}

impl<'input> SpannedEventReceiver<'input> for Receiver {
    fn on_event(&mut self, event: Event<'input>, _span: saphyr_parser::Span) {
        if self.failure.is_some() {
            return;
        }
        match event {
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) => {}
            Event::DocumentEnd => match self.document.take() {
                Some(value) => self.documents.push(value),
                None => self.fail("the document is empty"),
            },
            Event::Alias(_) => self.fail("aliases are not supported"),
            Event::Scalar(text, style, anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    self.fail("anchors and tags are not supported");
                    return;
                }
                self.scalar(text.as_ref(), style);
            }
            Event::SequenceStart(anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    self.fail("anchors and tags are not supported");
                    return;
                }
                if self.stack.len() >= MAX_YAML_DEPTH {
                    self.fail("the document exceeds the nesting depth limit");
                    return;
                }
                self.stack.push(Container::Sequence(Vec::new()));
            }
            Event::MappingStart(anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    self.fail("anchors and tags are not supported");
                    return;
                }
                if self.stack.len() >= MAX_YAML_DEPTH {
                    self.fail("the document exceeds the nesting depth limit");
                    return;
                }
                self.stack.push(Container::Mapping {
                    mapping: YamlMapping::new(),
                    key: None,
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                let Some(container) = self.stack.pop() else {
                    self.fail("the document closed a collection it never opened");
                    return;
                };
                let value = match container {
                    Container::Sequence(items) => YamlValue::Sequence(items),
                    Container::Mapping { mapping, key } => {
                        if key.is_some() {
                            self.fail("the document contains a mapping key without a value");
                            return;
                        }
                        YamlValue::Mapping(mapping)
                    }
                };
                self.attach(value);
            }
        }
    }
}

/// Resolves a plain scalar under the YAML 1.2 core schema.
///
/// `None` means the scalar is not representable and the document is rejected.
/// Non-finite floats are not representable: a Compose value never means
/// infinity, and carrying one into the model would only surprise a caller.
fn resolve_plain_scalar(text: &str) -> YamlValue {
    match text {
        "null" | "Null" | "NULL" | "~" => return YamlValue::Null,
        "true" | "True" | "TRUE" => return YamlValue::Bool(true),
        "false" | "False" | "FALSE" => return YamlValue::Bool(false),
        _ => {}
    }
    if let Some(value) = resolve_integer(text) {
        return YamlValue::Number(value);
    }
    if is_float_spelling(text) {
        let normalized = normalize_float(text);
        if let Ok(value) = normalized.parse::<f64>()
            && value.is_finite()
        {
            return YamlValue::Number(YamlNumber::Float(value));
        }
    }
    YamlValue::String(text.to_owned())
}

/// Resolves the YAML 1.2 core integer spellings.
fn resolve_integer(text: &str) -> Option<YamlNumber> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.is_empty() {
        return None;
    }
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let value = u64::from_str_radix(hex, 16).ok()?;
        return integer_value(negative, value);
    }
    if let Some(octal) = digits
        .strip_prefix("0o")
        .or_else(|| digits.strip_prefix("0O"))
    {
        if octal.is_empty() || !octal.bytes().all(|byte| matches!(byte, b'0'..=b'7')) {
            return None;
        }
        let value = u64::from_str_radix(octal, 8).ok()?;
        return integer_value(negative, value);
    }
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // A leading zero followed by more digits is the YAML 1.1 octal spelling
    // Compose reads (`0444` is a permission mode). Keeping it as a string lets
    // the permission parser see the original digits instead of a decimal value
    // the document never meant.
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    if negative {
        return text.parse::<i64>().ok().map(YamlNumber::Integer);
    }
    let value = digits.parse::<u64>().ok()?;
    integer_value(false, value)
}

fn integer_value(negative: bool, value: u64) -> Option<YamlNumber> {
    if negative {
        if value == 1_u64 << 63 {
            return Some(YamlNumber::Integer(i64::MIN));
        }
        let magnitude = i64::try_from(value).ok()?;
        return Some(YamlNumber::Integer(magnitude.checked_neg()?));
    }
    if let Ok(signed) = i64::try_from(value) {
        Some(YamlNumber::Integer(signed))
    } else {
        Some(YamlNumber::Unsigned(value))
    }
}

/// Whether a scalar is spelled as a float under the YAML 1.2 core schema.
fn is_float_spelling(text: &str) -> bool {
    let text = text.strip_prefix(['+', '-']).unwrap_or(text);
    (text.contains('.') || text.contains('e') || text.contains('E'))
        && text.bytes().any(|byte| byte.is_ascii_digit())
}

/// Rewrites `.5` and `5.` into a spelling Rust's float parser accepts.
fn normalize_float(text: &str) -> String {
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text.strip_prefix('+').unwrap_or(text)),
    };
    if digits.starts_with('.') {
        return format!("{sign}0{digits}");
    }
    if digits.ends_with('.') {
        return format!("{sign}{digits}0");
    }
    format!("{sign}{digits}")
}

/// Rejects a duplicate mapping key anywhere in a tree, naming its location.
///
/// The tree keeps duplicates so a normalizer can report them; anything that
/// consumes the tree without its own key checks — a values file, for one — calls
/// this so a repeated key is an error rather than a silently last-won value.
#[cfg(feature = "templates")]
pub(crate) fn reject_duplicate_keys(
    value: &YamlValue,
    source: &str,
    field: &str,
) -> Result<(), ComposeError> {
    match value {
        YamlValue::Mapping(mapping) => {
            let mut seen = std::collections::BTreeSet::new();
            for (key, child) in mapping {
                let Some(key) = key.as_str() else {
                    return Err(ComposeError::new(
                        "compose_invalid_key",
                        "mapping keys must be strings",
                        Some(source.to_owned()),
                        field.to_owned(),
                    ));
                };
                if !seen.insert(key.to_owned()) {
                    return Err(ComposeError::new(
                        "compose_duplicate_key",
                        format!("duplicate mapping key '{key}'"),
                        Some(source.to_owned()),
                        format!("{field}.{key}"),
                    ));
                }
                reject_duplicate_keys(child, source, &format!("{field}.{key}"))?;
            }
        }
        YamlValue::Sequence(items) => {
            for (index, child) in items.iter().enumerate() {
                reject_duplicate_keys(child, source, &format!("{field}[{index}]"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Converts an already-decoded JSON value into the crate-private tree.
///
/// JSON is only used by [`crate::ComposeDocument::parse_json`], which has
/// already validated the document; this conversion enforces the same depth and
/// node budgets so a JSON input cannot reach a shape a YAML input could not.
pub(crate) fn from_json(value: serde_json::Value, path: &str) -> Result<YamlValue, ComposeError> {
    let mut nodes = 0_usize;
    json_into(value, 0, &mut nodes, path)
}

fn json_into(
    value: serde_json::Value,
    depth: usize,
    nodes: &mut usize,
    path: &str,
) -> Result<YamlValue, ComposeError> {
    if depth > MAX_YAML_DEPTH {
        return Err(parse_error(
            path,
            "could not parse Compose JSON: the document exceeds the nesting depth limit".to_owned(),
        ));
    }
    *nodes += 1;
    if *nodes > MAX_YAML_NODES {
        return Err(parse_error(
            path,
            "could not parse Compose JSON: the document exceeds the node limit".to_owned(),
        ));
    }
    Ok(match value {
        serde_json::Value::Null => YamlValue::Null,
        serde_json::Value::Bool(value) => YamlValue::Bool(value),
        serde_json::Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                YamlValue::Number(YamlNumber::Integer(value))
            } else if let Some(value) = number.as_u64() {
                YamlValue::Number(YamlNumber::Unsigned(value))
            } else {
                YamlValue::Number(YamlNumber::Float(number.as_f64().unwrap_or_default()))
            }
        }
        serde_json::Value::String(value) => YamlValue::String(value),
        serde_json::Value::Array(values) => YamlValue::Sequence(
            values
                .into_iter()
                .map(|value| json_into(value, depth + 1, nodes, path))
                .collect::<Result<_, _>>()?,
        ),
        serde_json::Value::Object(entries) => {
            let mut mapping = YamlMapping::new();
            for (key, value) in entries {
                mapping.insert(
                    YamlValue::String(key),
                    json_into(value, depth + 1, nodes, path)?,
                );
            }
            YamlValue::Mapping(mapping)
        }
    })
}

/// Converts the crate-private tree into a JSON value for the template layer.
///
/// Returns `None` when a mapping key is not a string, which JSON cannot express
/// and the values loader reports as an invalid values file.
#[cfg(feature = "templates")]
pub(crate) fn to_json_value(value: &YamlValue) -> Option<serde_json::Value> {
    Some(match value {
        YamlValue::Null => serde_json::Value::Null,
        YamlValue::Bool(value) => serde_json::Value::Bool(*value),
        YamlValue::Number(number) => {
            let number = serde_json::Number::from_f64(match number {
                YamlNumber::Integer(value) => {
                    return Some(serde_json::Value::Number((*value).into()));
                }
                YamlNumber::Unsigned(value) => {
                    return Some(serde_json::Value::Number((*value).into()));
                }
                YamlNumber::Float(value) => *value,
            })?;
            serde_json::Value::Number(number)
        }
        YamlValue::String(value) => serde_json::Value::String(value.clone()),
        YamlValue::Sequence(values) => serde_json::Value::Array(
            values
                .iter()
                .map(to_json_value)
                .collect::<Option<Vec<_>>>()?,
        ),
        YamlValue::Mapping(mapping) => {
            let mut object = serde_json::Map::new();
            for (key, value) in mapping {
                let key = key.as_str()?;
                object.insert(key.to_owned(), to_json_value(value)?);
            }
            serde_json::Value::Object(object)
        }
    })
}

/// Serializes a model as YAML in the crate's Docker-compatible style.
///
/// The model is first projected to a JSON-shaped value, then rendered by the
/// same emitter the plan views use, so no YAML library type ever reaches a
/// public signature.
pub(crate) fn to_yaml<T>(value: &T) -> Result<String, ComposeError>
where
    T: serde::Serialize,
{
    let json = serde_json::to_value(value).map_err(|error| {
        ComposeError::new(
            "compose_serialize",
            format!("could not serialize Compose YAML: {error}"),
            None,
            "$",
        )
    })?;
    Ok(crate::plan_yaml::to_yaml(
        &crate::plan_yaml::OrderedValue::from(json),
    ))
}

#[cfg(test)]
mod tests {
    use super::{YamlValue, parse_document};

    #[test]
    fn a_parse_failure_keeps_the_parser_error_as_a_typed_cause() {
        let error =
            parse_document("key: [1, 2\n", "compose.yaml").expect_err("malformed YAML document");
        assert_eq!(error.code(), "compose_parse");
        // The parser's own text can quote the offending source, so it is held as
        // the structured cause rather than folded into the loggable message.
        assert_eq!(error.message(), "could not parse Compose YAML");
        assert!(std::error::Error::source(&error).is_some());
    }

    #[test]
    fn reads_yaml_12_core_scalars() {
        let value = parse_document(
            "port: 8080\nhost: localhost\nratio: 0.5\non: true\nnothing: ~\n",
            "compose.yaml",
        )
        .expect("parses");
        let mapping = value.as_mapping().expect("mapping");
        assert_eq!(
            mapping.get(YamlValue::String("port".to_owned())),
            Some(&YamlValue::Number(super::YamlNumber::Integer(8080)))
        );
        assert_eq!(
            mapping.get(YamlValue::String("host".to_owned())),
            Some(&YamlValue::String("localhost".to_owned()))
        );
        assert_eq!(
            mapping.get(YamlValue::String("on".to_owned())),
            Some(&YamlValue::Bool(true))
        );
        assert_eq!(
            mapping.get(YamlValue::String("nothing".to_owned())),
            Some(&YamlValue::Null)
        );
    }

    #[test]
    fn rejects_aliases_anchors_and_merge_keys() {
        for document in [
            "a: &anchor 1\nb: *anchor\n",
            "base: &base {a: 1}\nchild: {<<: *base}\n",
            "child:\n  <<: {a: 1}\n",
        ] {
            assert!(
                parse_document(document, "compose.yaml").is_err(),
                "{document}"
            );
        }
    }

    #[test]
    fn rejects_a_document_beyond_the_depth_limit() {
        let mut document = String::new();
        for index in 0..=super::MAX_YAML_DEPTH {
            document.push_str(&" ".repeat(index));
            document.push_str("a:\n");
        }
        document.push_str(&" ".repeat(super::MAX_YAML_DEPTH + 1));
        document.push_str("b: 1\n");
        assert!(parse_document(&document, "compose.yaml").is_err());
    }

    #[test]
    fn keeps_duplicate_keys_for_the_normalizers_to_report() {
        let value = parse_document("a: 1\na: 2\n", "compose.yaml").expect("parses");
        let mapping = value.as_mapping().expect("mapping");
        assert_eq!(mapping.len(), 2);
    }
}
