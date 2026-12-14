//! Opt-in, bounded Go-template rendering for explicit Bake sources.

use std::{collections::BTreeMap, fmt, sync::Arc};

use crate::environment::Environment;
pub use neotales_gotmpl::{Error as TemplateError, ParseOptions, RenderOptions};
use neotales_gotmpl::{Template, Value as EngineValue};
pub use neotales_sprig::Value;

use crate::VariableValues;

/// Maximum nesting depth accepted while converting a caller value into the
/// engine value graph and back.
pub const MAX_TEMPLATE_VALUE_DEPTH: usize = 64;

/// Maximum aggregate string bytes accepted while converting caller values.
pub const MAX_TEMPLATE_VALUE_BYTES: usize = 4 * 1024 * 1024;

/// The engine-to-helper value bridge and the safe helper set.
///
/// `neotales-gotmpl` ships no helper library, and `neotales-sprig` does not
/// depend on an engine, so the two value types are distinct on purpose and
/// joining them is the caller's job. This module is that join: the nine-variant
/// conversion in each direction, and one function map that registers the whole
/// safe helper set against it.
///
/// It lives here rather than in a shared crate because a crate holding it would
/// be a dependency of both this crate and `neotales-docker-compose`, and an
/// unpublished crate in that position would stop either from being published.
///
/// The environment `env` and `expandenv` read is the `.env` namespace of the
/// values map, not the process environment, so the same source and the same
/// values render the same bytes on a developer machine and in a pipeline.
mod sprig_helpers {
    use std::{collections::BTreeMap, sync::Arc};

    use neotales_gotmpl::{Error, FuncMap, Value as EngineValue};
    use neotales_sprig::{Context, Value as HelperValue};

    use super::{MAX_TEMPLATE_VALUE_BYTES, MAX_TEMPLATE_VALUE_DEPTH};

    /// Accounts for `amount` bytes and refuses the conversion when the shared
    /// budget is exceeded.
    fn account(bytes: &mut usize, amount: usize) -> Result<(), Error> {
        *bytes = bytes.saturating_add(amount);
        if *bytes > MAX_TEMPLATE_VALUE_BYTES {
            Err(Error::ResourceLimitExceeded)
        } else {
            Ok(())
        }
    }

    /// Charges one borrowed engine value against `used` without copying it.
    ///
    /// The conversion that follows ([`from_engine`]) consumes an owned value,
    /// so the only way to refuse an oversized argument before it is cloned is
    /// to measure the borrow first. The walk is iterative and depth-bounded so
    /// the measurement itself cannot overflow the stack.
    pub(super) fn check_argument_budget(value: &EngineValue, used: usize) -> Result<(), Error> {
        let mut total = used;
        let mut stack = vec![(value, 1usize)];
        while let Some((value, depth)) = stack.pop() {
            if depth > MAX_TEMPLATE_VALUE_DEPTH {
                return Err(Error::ResourceLimitExceeded);
            }
            let amount = match value {
                EngineValue::String(text) => text.len(),
                EngineValue::List(values) => {
                    for value in values {
                        stack.push((value, depth + 1));
                    }
                    0
                }
                EngineValue::Map(values) => {
                    for (name, value) in values {
                        total = total.saturating_add(name.len());
                        stack.push((value, depth + 1));
                    }
                    0
                }
                EngineValue::Object { display, members } => {
                    for (name, value) in members {
                        total = total.saturating_add(name.len());
                        stack.push((value, depth + 1));
                    }
                    display.len()
                }
                EngineValue::Method { helper, receiver } => {
                    stack.push((receiver.as_ref(), depth + 1));
                    helper.len()
                }
                _ => 0,
            };
            total = total.saturating_add(amount);
            if total > MAX_TEMPLATE_VALUE_BYTES {
                return Err(Error::ResourceLimitExceeded);
            }
        }
        Ok(())
    }

    /// Converts one caller value into the engine's value of the same shape.
    ///
    /// Both enums are `#[non_exhaustive]`. A future variant this adapter does
    /// not know yet is carried as its rendered text: the value survives with
    /// the meaning it displays, rather than being dropped or guessed at. The
    /// walk is depth- and byte-bounded so a caller cannot overflow the stack or
    /// the renderer's memory with a deeply nested value.
    pub(super) fn to_engine(value: &HelperValue, bytes: &mut usize) -> Result<EngineValue, Error> {
        convert_to_engine(value, 0, bytes)
    }

    fn convert_to_engine(
        value: &HelperValue,
        depth: usize,
        bytes: &mut usize,
    ) -> Result<EngineValue, Error> {
        if depth > MAX_TEMPLATE_VALUE_DEPTH {
            return Err(Error::ResourceLimitExceeded);
        }
        let converted = match value {
            HelperValue::String(value) => {
                account(bytes, value.len())?;
                EngineValue::String(value.clone())
            }
            HelperValue::Bool(value) => EngineValue::Bool(*value),
            HelperValue::Int(value) => EngineValue::Int(*value),
            HelperValue::Uint(value) => EngineValue::Uint(*value),
            HelperValue::Float(value) => EngineValue::Float(*value),
            HelperValue::Null => EngineValue::Null,
            HelperValue::List(values) => EngineValue::List(
                values
                    .iter()
                    .map(|value| convert_to_engine(value, depth + 1, bytes))
                    .collect::<Result<_, _>>()?,
            ),
            HelperValue::Map(values) => {
                let mut converted = BTreeMap::new();
                for (key, value) in values {
                    account(bytes, key.len())?;
                    converted.insert(key.clone(), convert_to_engine(value, depth + 1, bytes)?);
                }
                EngineValue::Map(converted)
            }
            HelperValue::Object { display, members } => {
                account(bytes, display.len())?;
                let mut converted = BTreeMap::new();
                for (key, value) in members {
                    account(bytes, key.len())?;
                    converted.insert(key.clone(), convert_to_engine(value, depth + 1, bytes)?);
                }
                EngineValue::Object {
                    display: display.clone(),
                    members: converted,
                }
            }
            HelperValue::Method { helper, receiver } => {
                account(bytes, helper.len())?;
                EngineValue::Method {
                    helper: helper.clone(),
                    receiver: Box::new(convert_to_engine(receiver, depth + 1, bytes)?),
                }
            }
            _ => {
                let rendered = value.render();
                account(bytes, rendered.len())?;
                EngineValue::String(rendered)
            }
        };
        Ok(converted)
    }

    /// Converts one helper result back into the engine's value type.
    ///
    /// The unknown-variant and resource rules are the ones [`to_engine`]
    /// documents.
    pub(super) fn from_engine(value: EngineValue, bytes: &mut usize) -> Result<HelperValue, Error> {
        convert_from_engine(value, 0, bytes)
    }

    fn convert_from_engine(
        value: EngineValue,
        depth: usize,
        bytes: &mut usize,
    ) -> Result<HelperValue, Error> {
        if depth > MAX_TEMPLATE_VALUE_DEPTH {
            return Err(Error::ResourceLimitExceeded);
        }
        let converted = match value {
            EngineValue::String(value) => {
                account(bytes, value.len())?;
                HelperValue::String(value)
            }
            EngineValue::Bool(value) => HelperValue::Bool(value),
            EngineValue::Int(value) => HelperValue::Int(value),
            EngineValue::Uint(value) => HelperValue::Uint(value),
            EngineValue::Float(value) => HelperValue::Float(value),
            EngineValue::Null => HelperValue::Null,
            EngineValue::List(values) => HelperValue::List(
                values
                    .into_iter()
                    .map(|value| convert_from_engine(value, depth + 1, bytes))
                    .collect::<Result<_, _>>()?,
            ),
            EngineValue::Map(values) => {
                let mut converted = BTreeMap::new();
                for (key, value) in values {
                    account(bytes, key.len())?;
                    converted.insert(key, convert_from_engine(value, depth + 1, bytes)?);
                }
                HelperValue::Map(converted)
            }
            EngineValue::Object { display, members } => {
                account(bytes, display.len())?;
                let mut converted = BTreeMap::new();
                for (key, value) in members {
                    account(bytes, key.len())?;
                    converted.insert(key, convert_from_engine(value, depth + 1, bytes)?);
                }
                HelperValue::Object {
                    display,
                    members: converted,
                }
            }
            EngineValue::Method { helper, receiver } => {
                account(bytes, helper.len())?;
                HelperValue::Method {
                    helper,
                    receiver: Box::new(convert_from_engine(*receiver, depth + 1, bytes)?),
                }
            }
            _ => {
                let rendered = value.render();
                account(bytes, rendered.len())?;
                HelperValue::String(rendered)
            }
        };
        Ok(converted)
    }

    /// Builds a function map holding every safe helper, reading `environment`.
    pub(super) fn functions(environment: Arc<BTreeMap<String, String>>) -> FuncMap {
        let mut functions = FuncMap::new();
        functions.register_names(&neotales_sprig::helper_names(), move |name, arguments| {
            // Which helpers want their arguments already rendered is a property
            // of the helper set, so it is asked here once per call rather than
            // guessed from the name.
            let rendered_arguments = neotales_sprig::takes_rendered_strings(name);
            let mut argument_bytes = 0usize;
            let arguments: Vec<HelperValue> = arguments
                .iter()
                .map(|argument| {
                    // Charge the borrow before cloning it: `from_engine` takes
                    // ownership, so an unmeasured argument would be duplicated
                    // once before the shared budget could refuse it.
                    check_argument_budget(argument, argument_bytes)?;
                    let value = from_engine(argument.clone(), &mut argument_bytes)?;
                    Ok(if rendered_arguments {
                        HelperValue::String(value.render())
                    } else {
                        value
                    })
                })
                .collect::<Result<_, Error>>()?;
            let context = Context::with_environment(environment.as_ref());
            let value = neotales_sprig::call_with(name, &arguments, &context)
                .map_err(|error| Error::from(error.to_string()))?;
            let mut result_bytes = 0usize;
            to_engine(&value, &mut result_bytes)
        });
        functions
    }

    /// Reads the template's own environment out of the `.env` namespace.
    ///
    /// A template with no `.env` namespace has an empty environment rather than
    /// none, so `env` reports an unset name as the empty string, which is what
    /// Go's sprig `env` does. The aggregate rendered environment is bounded,
    /// and each entry is measured before it is rendered so an oversized value
    /// is refused before the rendered copy exists.
    pub(super) fn environment(
        values: &BTreeMap<String, HelperValue>,
    ) -> Result<BTreeMap<String, String>, Error> {
        let mut environment = BTreeMap::new();
        let mut bytes = 0usize;
        if let Some(HelperValue::Map(entries)) = values.get("env") {
            for (name, value) in entries {
                // The rendered text is a copy of the value, so verify the
                // source's depth and string budget first.
                let mut source_bytes = 0usize;
                super::check_value_budget(value, &mut source_bytes)?;
                // Reserve the entry against the *aggregate* budget before the
                // rendered copy exists. A rendered value can be longer than its
                // source — a list renders brackets and separators — so the
                // prospective rendered size is what has to fit. Rendering first
                // and charging afterwards would materialize one entry past the
                // aggregate limit before refusing it.
                let reserved = name.len().saturating_add(rendered_value_bytes_bound(value));
                if bytes.saturating_add(reserved) > MAX_TEMPLATE_VALUE_BYTES {
                    return Err(Error::ResourceLimitExceeded);
                }
                let rendered = value.render();
                // The reservation is an upper bound, so the sum of what was
                // actually retained can never exceed the aggregate budget.
                bytes = bytes
                    .saturating_add(name.len())
                    .saturating_add(rendered.len());
                environment.insert(name.clone(), rendered);
            }
        }
        Ok(environment)
    }

    /// Returns an upper bound on the bytes [`HelperValue::render`] would write.
    ///
    /// The environment budget has to refuse an oversized entry *before* the
    /// rendered copy exists, and the renderer has no output cap, so this walks
    /// the same shape and counts what rendering writes: a list contributes a
    /// bracket at each end plus a space between items, a map contributes
    /// `map[`, a `key:` per member, a space between members and a closing
    /// bracket, and a scalar contributes its own text. The value is depth- and
    /// size-bounded by [`check_value_budget`] before this runs; each level's own
    /// brackets are counted here, so the bound is never smaller than the
    /// rendered text.
    pub(super) fn rendered_value_bytes_bound(value: &HelperValue) -> usize {
        // The renderer stops expanding a list or map at this depth and writes
        // its placeholder instead. `check_value_budget` already refuses a value
        // that deep, so the arm only keeps this walk total.
        const RENDER_DEPTH_LIMIT: usize = 128;
        let mut total = 0usize;
        let mut stack = vec![(value, 1usize)];
        while let Some((value, depth)) = stack.pop() {
            match value {
                HelperValue::String(text) | HelperValue::Object { display: text, .. } => {
                    total = total.saturating_add(text.len());
                }
                // A method renders as its helper's name; the receiver is not
                // printed.
                HelperValue::Method { helper, .. } => {
                    total = total.saturating_add(helper.len());
                }
                HelperValue::Bool(_) => total = total.saturating_add(5),
                // `i64::MIN` is twenty characters with its sign, and the largest
                // `u64` is twenty digits.
                HelperValue::Int(_) | HelperValue::Uint(_) => total = total.saturating_add(20),
                // The renderer stages the shortest scientific form in a 32-byte
                // buffer and never writes more than that for one float.
                HelperValue::Float(_) => total = total.saturating_add(32),
                // `Null` renders as `<no value>`.
                HelperValue::Null => total = total.saturating_add(10),
                HelperValue::List(_) if depth >= RENDER_DEPTH_LIMIT => {
                    total = total.saturating_add(5);
                }
                HelperValue::Map(_) if depth >= RENDER_DEPTH_LIMIT => {
                    total = total.saturating_add(8);
                }
                HelperValue::List(values) => {
                    total = total.saturating_add(2);
                    total = total.saturating_add(values.len().saturating_sub(1));
                    for value in values {
                        stack.push((value, depth + 1));
                    }
                }
                HelperValue::Map(values) => {
                    total = total.saturating_add(5);
                    total = total.saturating_add(values.len().saturating_sub(1));
                    for (name, value) in values {
                        total = total.saturating_add(name.len() + 1);
                        stack.push((value, depth + 1));
                    }
                }
                // `Value` is `#[non_exhaustive]`: a future variant this adapter
                // cannot measure is treated as unbounded, so the entry is
                // refused rather than under-counted.
                _ => total = MAX_TEMPLATE_VALUE_BYTES,
            }
        }
        total
    }
}

/// Bounds and cooperative cancellation for one Bake template render.
///
/// The parse and render limits are the stable public contracts from
/// `neotales-gotmpl`. A cancellation callback is observed during both parsing
/// and rendering.
///
/// The cancellation callback is a borrowed `&'a dyn Fn() -> bool` with no
/// `Send` or `Sync` bound on the erased trait object. That erasure is what lets
/// a caller pass a closure that borrows local state, and it also means these
/// options are neither `Send` nor `Sync`: the missing auto-trait comes from the
/// callback type itself, not from the concrete closure it borrows, so no
/// closure choice can add it back. They cannot outlive the borrow.
///
/// The type is `#[non_exhaustive]`: build it from [`TemplateOptions::default`]
/// or [`TemplateOptions::new`] and the `with_*` methods.
#[non_exhaustive]
#[derive(Clone, Copy, Default)]
pub struct TemplateOptions<'a> {
    /// Bounds applied while parsing the template source.
    pub parse: ParseOptions,
    /// Bounds and cancellation applied while rendering explicit values.
    pub render: RenderOptions<'a>,
}

impl<'a> TemplateOptions<'a> {
    /// Creates the default finite parse and render limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns these options with different parse limits.
    #[must_use]
    pub fn with_parse_options(mut self, options: ParseOptions) -> Self {
        self.parse = options;
        self
    }

    /// Returns these options with different render limits and cancellation.
    #[must_use]
    pub fn with_render_options(mut self, options: RenderOptions<'a>) -> Self {
        self.render = options;
        self
    }

    /// Returns these options with one cancellation callback for both phases.
    #[must_use]
    pub fn with_cancellation(mut self, callback: &'a dyn Fn() -> bool) -> Self {
        self.render.is_cancelled = Some(callback);
        self
    }
}

impl fmt::Debug for TemplateOptions<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TemplateOptions")
            .field("parse", &self.parse)
            .field("render", &self.render)
            .finish()
    }
}

/// Explicit values accepted by the Bake template adapter.
///
/// The environment implementations are the preferred path because they retain
/// order and platform-aware key identity. The typed-map implementation keeps
/// the pre-RD-009 template API source-compatible for callers that need helper
/// values which are not environment strings.
///
/// Returning a [`Result`] lets an implementation refuse a value set before the
/// renderer copies or walks it, so a deeply nested or oversized map fails with
/// [`TemplateError::ResourceLimitExceeded`] instead of overflowing the stack.
pub trait TemplateValues {
    /// Converts this value set into the deterministic typed template context.
    ///
    /// # Errors
    ///
    /// Returns a resource-limit error when the value set exceeds the crate's
    /// depth or aggregate byte budget.
    fn template_values(&self) -> Result<BTreeMap<String, Value>, TemplateError>;
}

impl TemplateValues for VariableValues {
    fn template_values(&self) -> Result<BTreeMap<String, Value>, TemplateError> {
        let mut bytes = 0usize;
        let mut values = BTreeMap::new();
        for (name, value) in self.iter() {
            // Charge both strings against the budget before either is copied,
            // so an oversized value set is refused rather than materialized
            // once and measured afterwards.
            add_value_bytes(&mut bytes, name.len())?;
            add_value_bytes(&mut bytes, value.len())?;
            values.insert(name.to_owned(), Value::String(value.to_owned()));
        }
        Ok(values)
    }
}

impl TemplateValues for Environment {
    fn template_values(&self) -> Result<BTreeMap<String, Value>, TemplateError> {
        let mut bytes = 0usize;
        let mut values = BTreeMap::new();
        for (name, value) in self.as_map() {
            add_value_bytes(&mut bytes, name.len())?;
            add_value_bytes(&mut bytes, value.len())?;
            values.insert(name.to_owned(), Value::String(value.to_owned()));
        }
        Ok(values)
    }
}

impl TemplateValues for BTreeMap<String, Value> {
    fn template_values(&self) -> Result<BTreeMap<String, Value>, TemplateError> {
        // Verify the tree before cloning it: a derived clone of a deeply nested
        // value would recurse just like the conversion did.
        let mut bytes = 0usize;
        for (name, value) in self {
            bytes = bytes.saturating_add(name.len());
            check_value_budget(value, &mut bytes)?;
        }
        Ok(self.clone())
    }
}

/// Iteratively verifies a caller value's depth and aggregate string bytes.
///
/// The walk uses an explicit worklist, so an attacker cannot trade the clone's
/// stack for this check's stack.
fn check_value_budget(value: &Value, bytes: &mut usize) -> Result<(), TemplateError> {
    let mut stack = vec![(value, 1usize)];
    while let Some((value, depth)) = stack.pop() {
        if depth > MAX_TEMPLATE_VALUE_DEPTH {
            return Err(TemplateError::ResourceLimitExceeded);
        }
        match value {
            Value::String(text) => add_value_bytes(bytes, text.len())?,
            Value::List(values) => {
                for value in values {
                    stack.push((value, depth + 1));
                }
            }
            Value::Map(values) => {
                for (name, value) in values {
                    add_value_bytes(bytes, name.len())?;
                    stack.push((value, depth + 1));
                }
            }
            Value::Object { display, members } => {
                add_value_bytes(bytes, display.len())?;
                for (name, value) in members {
                    add_value_bytes(bytes, name.len())?;
                    stack.push((value, depth + 1));
                }
            }
            Value::Method { helper, receiver } => {
                add_value_bytes(bytes, helper.len())?;
                stack.push((receiver, depth + 1));
            }
            // Scalars need no accounting, and a future variant this adapter
            // cannot see into is bounded by the conversion's rendered-text
            // fallback.
            _ => {}
        }
    }
    Ok(())
}

fn add_value_bytes(bytes: &mut usize, amount: usize) -> Result<(), TemplateError> {
    *bytes = bytes.saturating_add(amount);
    if *bytes > MAX_TEMPLATE_VALUE_BYTES {
        Err(TemplateError::ResourceLimitExceeded)
    } else {
        Ok(())
    }
}

/// Renders one explicit Bake source with the ordered variable model.
///
/// The same [`VariableValues`] instance can be passed to
/// [`crate::normalize_with_values`] or produced by the explicit dotenv loader.
/// Sources without a Go-template opening delimiter are returned unchanged and
/// do not invoke parsing, rendering, cancellation, or value conversion.
/// Template errors are returned directly from `neotales-gotmpl`; rendered
/// values are never added to diagnostics.
///
/// # Examples
///
/// ```
/// use neotales_docker_bake::{TemplateOptions, VariableValues, render_template};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let values = VariableValues::from_pairs([("name", "app")]);
/// let rendered = render_template("image: {{ .name }}", &values, &TemplateOptions::default())?;
/// assert_eq!(rendered, "image: app");
///
/// let rejected = render_template("{{", &VariableValues::new(), &TemplateOptions::default());
/// assert!(rejected.is_err());
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns a parse, safe-helper, cancellation, or resource-limit error.
pub fn render_template<V>(
    source: &str,
    values: &V,
    options: &TemplateOptions<'_>,
) -> Result<String, TemplateError>
where
    V: TemplateValues + ?Sized,
{
    if source.len() > options.parse.max_source_length {
        return Err(TemplateError::ResourceLimitExceeded);
    }
    if !source.contains("{{") {
        // The fast path produces the source itself, so it must respect the
        // render output limit just as the engine path does.
        if source.len() > options.render.max_output_length {
            return Err(TemplateError::ResourceLimitExceeded);
        }
        return Ok(source.to_owned());
    }

    let template = if let Some(is_cancelled) = options.render.is_cancelled {
        Template::parse_with_cancellation(source, options.parse, is_cancelled)?
    } else {
        Template::parse_with_options(source, options.parse)?
    };
    let values = values.template_values()?;
    // Convert before building the helper environment, so the depth and byte
    // bounds reject a deep tree before any helper rendering walks it.
    let mut value_bytes = 0usize;
    let engine_values: BTreeMap<String, EngineValue> = values
        .iter()
        .map(|(name, value)| {
            value_bytes = value_bytes.saturating_add(name.len());
            sprig_helpers::to_engine(value, &mut value_bytes).map(|value| (name.clone(), value))
        })
        .collect::<Result<_, _>>()?;
    let environment = Arc::new(sprig_helpers::environment(&values)?);
    let template = template.with_funcs(sprig_helpers::functions(environment));
    template.render_typed_with_options(&engine_values, options.render)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use neotales_gotmpl::{Error, Value as EngineValue};
    use neotales_sprig::Value as HelperValue;

    use super::{
        MAX_TEMPLATE_VALUE_BYTES,
        sprig_helpers::{check_argument_budget, environment, rendered_value_bytes_bound},
    };

    #[test]
    fn helper_argument_budget_refuses_oversized_values_before_cloning() {
        let oversized = EngineValue::String("x".repeat(MAX_TEMPLATE_VALUE_BYTES + 1));
        assert_eq!(
            check_argument_budget(&oversized, 0),
            Err(Error::ResourceLimitExceeded)
        );
        assert!(check_argument_budget(&EngineValue::String("ok".to_owned()), 0).is_ok());
        // A value that only crosses the budget once earlier arguments are
        // charged is refused before the next clone happens.
        let small = EngineValue::String("x".repeat(64));
        assert!(check_argument_budget(&small, MAX_TEMPLATE_VALUE_BYTES).is_err());
    }

    #[test]
    fn environment_budget_is_charged_before_rendering() {
        let mut entries = BTreeMap::new();
        entries.insert(
            "BIG".to_owned(),
            HelperValue::String("x".repeat(MAX_TEMPLATE_VALUE_BYTES + 1)),
        );
        let values = BTreeMap::from([("env".to_owned(), HelperValue::Map(entries))]);
        assert_eq!(environment(&values), Err(Error::ResourceLimitExceeded));
    }

    #[test]
    fn multi_entry_environment_rendering_stops_at_the_remaining_budget() {
        // The first entry consumes almost the whole aggregate budget; the
        // second's source is tiny but a list renders brackets and a separator
        // per item, so its prospective rendered size is what has to fit the
        // remaining bytes. It is refused before its rendered copy exists.
        let mut entries = BTreeMap::new();
        entries.insert(
            "FIRST".to_owned(),
            HelperValue::String("x".repeat(MAX_TEMPLATE_VALUE_BYTES - 64)),
        );
        entries.insert(
            "SECOND".to_owned(),
            HelperValue::List(vec![HelperValue::String("y".to_owned()); 200]),
        );
        let values = BTreeMap::from([("env".to_owned(), HelperValue::Map(entries))]);
        assert_eq!(environment(&values), Err(Error::ResourceLimitExceeded));
    }

    #[test]
    fn the_rendered_environment_bound_covers_the_rendered_text() {
        for value in [
            HelperValue::String("text".to_owned()),
            HelperValue::Int(i64::MIN),
            HelperValue::Uint(u64::MAX),
            HelperValue::Float(1.0e300),
            HelperValue::Bool(true),
            HelperValue::Null,
            HelperValue::List(vec![
                HelperValue::String("a".to_owned()),
                HelperValue::List(vec![HelperValue::Int(-1)]),
                HelperValue::Map(BTreeMap::from([(
                    "name".to_owned(),
                    HelperValue::String("value".to_owned()),
                )])),
            ]),
            HelperValue::Object {
                display: "object".to_owned(),
                members: BTreeMap::from([(
                    "name".to_owned(),
                    HelperValue::String("value".to_owned()),
                )]),
            },
            HelperValue::Method {
                helper: "semver".to_owned(),
                receiver: Box::new(HelperValue::String("1.2.3".to_owned())),
            },
        ] {
            let rendered = value.render();
            assert!(
                rendered_value_bytes_bound(&value) >= rendered.len(),
                "{rendered:?} exceeds its bound"
            );
        }
    }
}
