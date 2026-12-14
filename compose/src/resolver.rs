use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::ComposeError;
use crate::model::{
    ComposeDocument, ComposeInclude, ImageReference, has_interpolation_syntax,
    is_valid_environment_key, is_valid_project_name,
};
use crate::policy::{
    ComposePolicy, IncludePolicy, InterpolationMode, InterpolationPolicy, InterpolationValues,
    MergePolicy, MissingVariablePolicy,
};

const MAX_EXPANSION_DEPTH: usize = 32;

/// Maximum bytes the interpolations of one resolve pass may materialize.
///
/// The source size cap bounds the input; this bounds the output. A nested
/// `${A:-${B:-...}}` chain or a fallback repeated across a large source could
/// otherwise expand into a much larger string than the bytes it came from. The
/// budget is cumulative across every scalar the pass interpolates — not reset
/// per scalar — because a document of many small expansions can add up to the
/// same materialization as one large one.
pub(crate) const MAX_INTERPOLATED_BYTES: usize = 16 * 1024 * 1024;

/// Maximum include nesting the lightweight resolver will follow.
const MAX_INCLUDE_DEPTH: usize = 64;

/// Maximum documents the lightweight resolver will expand in one resolution.
const MAX_INCLUDE_WORK: usize = 4096;

/// A fully expanded, daemon-free Compose document.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResolvedComposeDocument {
    /// Optional project name from the merged source documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Optional legacy format version from the merged source documents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Resolved services in deterministic name order.
    #[serde(default)]
    pub services: BTreeMap<String, ResolvedComposeService>,
}

/// A fully expanded image-based Compose service.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResolvedComposeService {
    /// Expanded image reference.
    pub image: ImageReference,
    /// Expanded environment values in deterministic name order.
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
}

impl ResolvedComposeDocument {
    /// Returns a resolved service by name.
    #[must_use]
    pub fn service(&self, name: &str) -> Option<&ResolvedComposeService> {
        self.services.get(name)
    }

    /// Serializes the resolved document as deterministic pretty JSON.
    ///
    /// # Errors
    ///
    /// Returns an error if the model cannot be represented by `serde_json`.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Serializes the resolved document as YAML.
    ///
    /// # Errors
    ///
    /// Returns an error if the model cannot be represented as YAML.
    pub fn to_yaml(&self) -> Result<String, ComposeError> {
        crate::yaml::to_yaml(self)
    }
}

/// Daemon-free Compose normalization and interpolation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ComposeResolver;

impl ComposeResolver {
    /// Resolves one or more normalized documents using only explicit values.
    ///
    /// `include` is rejected under the default policy.  Use
    /// [`Self::resolve_with_includes`] when the caller has already loaded
    /// include documents and has selected [`IncludePolicy::CallerSupplied`].
    ///
    /// # Errors
    ///
    /// Returns an error for an empty input, a policy rejection, malformed
    /// interpolation, an unresolved required value, or an invalid normalized
    /// model.
    pub fn resolve(
        documents: &[ComposeDocument],
        values: &InterpolationValues,
        policy: ComposePolicy,
    ) -> Result<ResolvedComposeDocument, ComposeError> {
        Self::resolve_with_includes(documents, values, policy, &BTreeMap::new())
    }

    /// Resolves documents and caller-supplied include documents.
    ///
    /// The include map is an explicit authority boundary.  This method never
    /// opens a path, reads a `.env` file, or consults process state.  Include
    /// paths must match the map keys exactly after scalar interpolation.
    ///
    /// # Errors
    ///
    /// Returns an error when policy rejects a merge/include, an include is
    /// missing or cyclic, or scalar/model validation fails.
    pub fn resolve_with_includes(
        documents: &[ComposeDocument],
        values: &InterpolationValues,
        policy: ComposePolicy,
        included_documents: &BTreeMap<String, ComposeDocument>,
    ) -> Result<ResolvedComposeDocument, ComposeError> {
        if documents.is_empty() {
            return Err(ComposeError::new(
                "compose_empty_input",
                "at least one Compose document is required",
                None,
                "$",
            ));
        }

        let mut merged = None;
        let mut ancestors = Vec::new();
        let mut work = 0_usize;
        // One cumulative byte budget for every scalar this pass interpolates.
        // A per-scalar reset let a document of many expansions materialize the
        // limit once per scalar.
        let mut interpolated_bytes = MAX_INTERPOLATED_BYTES;
        for document in documents {
            let expanded = resolve_document(
                document,
                values,
                policy,
                included_documents,
                &mut ancestors,
                0,
                &mut work,
                &mut interpolated_bytes,
            )?;
            merged = Some(merge_documents(merged, expanded, policy.merge)?);
        }
        let document = merged.ok_or_else(|| {
            ComposeError::new(
                "compose_empty_input",
                "at least one Compose document is required",
                None,
                "$",
            )
        })?;

        Ok(build_resolved(document))
    }
}

/// Expands one scalar using the explicit interpolation policy.
///
/// This function implements only Compose-style `$NAME`, `${NAME}`, and `$$`
/// escapes plus the `:-`, `-`, `:?`, `?`, `:+`, and `+` operators.  It rejects
/// Go-template markers and never evaluates command substitutions.
///
/// # Errors
///
/// Returns an error when interpolation is disabled, a token is malformed,
/// command substitution is present, a required value is absent, or expansion
/// exceeds the bounded nesting depth or the output byte budget.
pub fn interpolate(
    value: &str,
    values: &InterpolationValues,
    policy: InterpolationPolicy,
) -> Result<String, ComposeError> {
    // A single scalar expanded on its own gets the whole budget; the resolver
    // passes one cumulative budget across every scalar instead.
    let mut budget = MAX_INTERPOLATED_BYTES;
    interpolate_with_budget(value, values, policy, "$", &mut budget)
}

/// Expands one scalar, charging a caller-owned cumulative budget.
///
/// The resolver shares one budget across every scalar in a pass, and the dotenv
/// loader shares one across a source, so neither can materialize more than the
/// limit by doing it in many small pieces. The budget is decremented as bytes
/// are appended, before the append, so a refused expansion never exists.
pub(crate) fn interpolate_with_budget(
    value: &str,
    values: &InterpolationValues,
    policy: InterpolationPolicy,
    path: &str,
    budget: &mut usize,
) -> Result<String, ComposeError> {
    // A Go template must be rendered before this runs. Nested Compose
    // expressions such as `${A:-${B}}` legitimately contain `}}`, so the check
    // walks balanced `${...}` spans instead of rejecting any `}}` it sees.
    if has_template_marker(value) {
        return Err(ComposeError::new(
            "compose_template_rejected",
            "Go-template syntax must be rendered before Compose interpolation",
            None,
            path,
        ));
    }
    if policy.mode == InterpolationMode::Disabled {
        if has_interpolation_syntax(value) {
            return Err(ComposeError::new(
                "compose_interpolation_disabled",
                "interpolation syntax is not allowed by the selected policy",
                None,
                path,
            ));
        }
        // The literal is copied into the output, so it is charged too.
        charge_interpolated(budget, value.len(), path)?;
        return Ok(value.to_owned());
    }
    expand_explicit(value, values, policy, path, 0, budget)
}

/// Charges `amount` bytes against the interpolation budget.
fn charge_interpolated(budget: &mut usize, amount: usize, path: &str) -> Result<(), ComposeError> {
    *budget = budget.checked_sub(amount).ok_or_else(|| {
        ComposeError::new(
            "compose_interpolation_limit",
            "interpolated output exceeds the byte limit",
            None,
            path,
        )
    })?;
    Ok(())
}

/// Charges and clones an injected value.
fn take_interpolated(value: &str, budget: &mut usize, path: &str) -> Result<String, ComposeError> {
    charge_interpolated(budget, value.len(), path)?;
    Ok(value.to_owned())
}

/// Whether a value carries a Go-template delimiter outside a balanced
/// `${...}` expression.
fn has_template_marker(value: &str) -> bool {
    let characters: Vec<char> = value.chars().collect();
    let mut index = 0;
    while index < characters.len() {
        if characters[index] == '$' && characters.get(index + 1) == Some(&'{') {
            if let Some(end) = matching_brace(&characters, index + 1) {
                index = end + 1;
                continue;
            }
            index += 2;
            continue;
        }
        if characters[index] == '{' && characters.get(index + 1) == Some(&'{') {
            return true;
        }
        if characters[index] == '}' && characters.get(index + 1) == Some(&'}') {
            return true;
        }
        index += 1;
    }
    false
}

/// Returns the index of the `}` matching the `{` at `open`.
fn matching_brace(characters: &[char], open: usize) -> Option<usize> {
    let mut depth = 0_usize;
    for (offset, character) in characters[open..].iter().enumerate() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

#[allow(
    clippy::too_many_arguments,
    reason = "the document, its policy, its include map, the traversal state, and the shared byte budget are all distinct"
)]
fn resolve_document(
    document: &ComposeDocument,
    values: &InterpolationValues,
    policy: ComposePolicy,
    included_documents: &BTreeMap<String, ComposeDocument>,
    ancestors: &mut Vec<String>,
    depth: usize,
    work: &mut usize,
    budget: &mut usize,
) -> Result<ComposeDocument, ComposeError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ComposeError::new(
            "compose_load_limit",
            "include nesting is too deep",
            None,
            "$.include",
        ));
    }
    *work = work.saturating_add(1);
    if *work > MAX_INCLUDE_WORK {
        return Err(ComposeError::new(
            "compose_load_limit",
            "include expansion limit exceeded",
            None,
            "$.include",
        ));
    }
    document.validate()?;

    if !document.include.is_empty() && policy.include == IncludePolicy::Reject {
        return Err(ComposeError::new(
            "compose_include_rejected",
            "include entries require the caller-supplied include policy",
            None,
            "$.include",
        ));
    }

    let mut merged = None;
    for (index, include) in document.include.iter().enumerate() {
        // The caller-supplied identity key is what this pass looks up, but it is
        // *interpolated*, so it is caller-derived text. A diagnostic names the
        // declaration by position instead: an interpolated path may itself carry
        // a value the caller injected, and an error message must never echo one.
        let identity = format!("$.include[{index}]");
        let include_path = include_path(include, values, policy, budget, &identity)?;
        if ancestors.iter().any(|ancestor| ancestor == &include_path) {
            return Err(ComposeError::new(
                "compose_include_cycle",
                "include cycle detected",
                None,
                identity,
            ));
        }
        let Some(included) = included_documents.get(&include_path) else {
            return Err(ComposeError::new(
                "compose_include_missing",
                "caller did not supply the referenced include document",
                None,
                identity,
            ));
        };
        ancestors.push(include_path);
        let expanded = resolve_document(
            included,
            values,
            policy,
            included_documents,
            ancestors,
            depth + 1,
            work,
            budget,
        );
        ancestors.pop();
        merged = Some(merge_documents(merged, expanded?, policy.merge)?);
    }

    let mut own = document.clone();
    own.include.clear();
    // Interpolate this source before it is merged, not after the merge. That is
    // the order the project loader uses, and it means a value an override file
    // supplies is resolved against the same values as the base without a second
    // pass that could expand a literal `$` the first pass produced.
    let own = interpolate_document(own, values, policy, budget)?;
    merged = Some(merge_documents(merged, own, policy.merge)?);
    Ok(merged.unwrap_or_else(|| ComposeDocument {
        name: None,
        version: None,
        services: BTreeMap::new(),
        include: Vec::new(),
        extensions: BTreeMap::new(),
    }))
}

fn include_path(
    include: &ComposeInclude,
    values: &InterpolationValues,
    policy: ComposePolicy,
    budget: &mut usize,
    identity: &str,
) -> Result<String, ComposeError> {
    // The result is the caller-supplied identity key, not a filesystem path this
    // crate resolved: `included_documents` is keyed by what the caller chose to
    // call the file. Diagnostics therefore name that identity and never a host
    // path the crate never saw — or an interpolated value the caller injected.
    let path = interpolate_with_budget(
        include.path.as_str(),
        values,
        policy.interpolation,
        identity,
        budget,
    )
    .map_err(|_| {
        ComposeError::new(
            "compose_invalid_include",
            "include path contains invalid interpolation",
            None,
            identity,
        )
    })?;
    if path.trim().is_empty() {
        return Err(ComposeError::new(
            "compose_invalid_include",
            "include path must not be empty",
            None,
            identity,
        ));
    }
    Ok(path)
}

fn merge_documents(
    left: Option<ComposeDocument>,
    right: ComposeDocument,
    policy: MergePolicy,
) -> Result<ComposeDocument, ComposeError> {
    let Some(mut left) = left else {
        return Ok(right);
    };
    if policy == MergePolicy::Reject {
        return Err(ComposeError::new(
            "compose_merge_rejected",
            "multiple Compose documents require an explicit merge policy",
            None,
            "$",
        ));
    }

    if right.name.is_some() {
        left.name = right.name;
    }
    if right.version.is_some() {
        left.version = right.version;
    }
    left.extensions.extend(right.extensions);
    for (name, service) in right.services {
        if policy == MergePolicy::MergeServices {
            if let Some(previous) = left.services.get_mut(&name) {
                previous.environment.extend(service.environment);
                previous.extensions.extend(service.extensions);
                previous.image = service.image;
            } else {
                left.services.insert(name, service);
            }
        } else {
            left.services.insert(name, service);
        }
    }
    Ok(left)
}

#[allow(
    clippy::too_many_lines,
    reason = "one pass over name, version, and every service field keeps the ordering explicit"
)]
fn interpolate_document(
    document: ComposeDocument,
    values: &InterpolationValues,
    policy: ComposePolicy,
    budget: &mut usize,
) -> Result<ComposeDocument, ComposeError> {
    let name = document
        .name
        .as_deref()
        .map(|value| interpolate_with_budget(value, values, policy.interpolation, "$.name", budget))
        .transpose()?;
    if name
        .as_deref()
        .is_some_and(|value| !is_valid_project_name(value))
    {
        return Err(ComposeError::new(
            "compose_invalid_project_name",
            "expanded project name is invalid",
            None,
            "$.name",
        ));
    }
    let version = document
        .version
        .as_deref()
        .map(|value| {
            interpolate_with_budget(value, values, policy.interpolation, "$.version", budget)
        })
        .transpose()?;

    let mut services = BTreeMap::new();
    for (service_name, service) in document.services {
        let service_path = format!("$.services.{service_name}");
        let image_path = format!("{service_path}.image");
        let image_text = interpolate_with_budget(
            service.image.as_str(),
            values,
            policy.interpolation,
            &image_path,
            budget,
        )?;
        let image = ImageReference::new(image_text).map_err(|_| {
            ComposeError::new(
                "compose_invalid_image",
                "expanded image must be a non-empty reference without whitespace",
                None,
                image_path,
            )
        })?;

        let mut environment = BTreeMap::new();
        for (key, value) in service.environment {
            // A mapping key is data, not a template: interpolating it would let
            // a value injected for interpolation choose which environment
            // variable a service reads. Values are interpolated; names are not.
            let resolved_key = key;
            if !is_valid_environment_key(&resolved_key) {
                return Err(ComposeError::new(
                    "compose_invalid_environment_name",
                    "expanded environment name is not a valid environment variable",
                    None,
                    format!("{service_path}.environment.{resolved_key}"),
                ));
            }
            let path = format!("{service_path}.environment.{resolved_key}");
            let resolved_value = match value {
                Some(value) => interpolate_with_budget(
                    value.as_str(),
                    values,
                    policy.interpolation,
                    &path,
                    budget,
                )?,
                None if policy.interpolation.mode == InterpolationMode::Disabled => {
                    return Err(ComposeError::new(
                        "compose_interpolation_disabled",
                        "pass-through environment values require explicit interpolation",
                        None,
                        path,
                    ));
                }
                None => match values.get(&resolved_key) {
                    // The pass-through copies the injected value into the
                    // resolved document, so it is charged against the same
                    // cumulative budget an interpolation would be. Copying it
                    // for free let a document of many pass-through variables
                    // materialize the limit once per variable.
                    Some(value) => take_interpolated(value, budget, &path)?,
                    None if policy.interpolation.missing == MissingVariablePolicy::Error => {
                        return Err(ComposeError::new(
                            "compose_missing_interpolation",
                            format!(
                                "required environment variable '{resolved_key}' is not injected"
                            ),
                            None,
                            path,
                        ));
                    }
                    None => String::new(),
                },
            };
            if environment
                .insert(resolved_key.clone(), Some(resolved_value))
                .is_some()
            {
                return Err(ComposeError::new(
                    "compose_duplicate_environment",
                    "interpolation produced duplicate environment names",
                    None,
                    format!("{service_path}.environment"),
                ));
            }
        }
        services.insert(
            service_name,
            crate::ComposeService {
                image,
                environment,
                extensions: service.extensions,
            },
        );
    }

    Ok(ComposeDocument {
        name,
        version,
        services,
        include: Vec::new(),
        extensions: document.extensions,
    })
}

fn build_resolved(document: ComposeDocument) -> ResolvedComposeDocument {
    let services = document
        .services
        .into_iter()
        .map(|(name, service)| {
            let environment = service
                .environment
                .into_iter()
                .map(|(key, value)| (key, value.unwrap_or_default()))
                .collect();
            (
                name,
                ResolvedComposeService {
                    image: service.image,
                    environment,
                },
            )
        })
        .collect();
    ResolvedComposeDocument {
        name: document.name,
        version: document.version,
        services,
    }
}

fn expand_explicit(
    value: &str,
    values: &InterpolationValues,
    policy: InterpolationPolicy,
    path: &str,
    depth: usize,
    budget: &mut usize,
) -> Result<String, ComposeError> {
    if depth > MAX_EXPANSION_DEPTH {
        return Err(ComposeError::new(
            "compose_interpolation_depth",
            "interpolation fallback nesting is too deep",
            None,
            path,
        ));
    }

    let characters: Vec<char> = value.chars().collect();
    let mut output = String::new();
    let mut index = 0;
    while index < characters.len() {
        if characters[index] != '$' {
            // A literal is appended as UTF-8, so a non-ASCII character costs
            // more than the one byte a `char` was charged.
            charge_interpolated(budget, characters[index].len_utf8(), path)?;
            output.push(characters[index]);
            index += 1;
            continue;
        }

        let Some(next) = characters.get(index + 1).copied() else {
            charge_interpolated(budget, 1, path)?;
            output.push('$');
            break;
        };
        if next == '$' {
            charge_interpolated(budget, 1, path)?;
            output.push('$');
            index += 2;
            continue;
        }
        if next == '(' {
            return Err(ComposeError::new(
                "compose_command_substitution_rejected",
                "command substitution is not supported",
                None,
                path,
            ));
        }
        if next == '{' {
            let Some(end) = matching_brace(&characters, index + 1) else {
                return Err(ComposeError::new(
                    "compose_invalid_interpolation",
                    "interpolation expression is missing a closing brace",
                    None,
                    path,
                ));
            };
            let expression: String = characters[index + 2..end].iter().collect();
            let (name, operator, fallback) = parse_expression(&expression).map_err(|message| {
                ComposeError::new("compose_invalid_interpolation", message, None, path)
            })?;
            let replacement = resolve_expression(
                &name,
                &operator,
                fallback.as_deref(),
                values,
                policy,
                path,
                depth,
                budget,
            )?;
            // `resolve_expression` has already charged the replacement's bytes
            // as it materialized them — an injected value through
            // `take_interpolated`, a fallback through its own expansion — so
            // appending it here charges nothing a second time. Charging again
            // would make the budget a function of how a value was spelled.
            output.push_str(&replacement);
            index = end + 1;
            continue;
        }

        if next.is_ascii_alphabetic() || next == '_' {
            let start = index + 1;
            let mut end = start;
            while end < characters.len()
                && (characters[end].is_ascii_alphanumeric() || characters[end] == '_')
            {
                end += 1;
            }
            let name: String = characters[start..end].iter().collect();
            let replacement =
                resolve_expression(&name, "", None, values, policy, path, depth, budget)?;
            // The replacement was charged as it was materialized.
            output.push_str(&replacement);
            index = end;
        } else {
            charge_interpolated(budget, 1, path)?;
            output.push('$');
            index += 1;
        }
    }
    Ok(output)
}

fn parse_expression(expression: &str) -> Result<(String, String, Option<String>), String> {
    if expression.is_empty() {
        return Err("interpolation expression must contain a variable name".to_owned());
    }
    let characters: Vec<char> = expression.chars().collect();
    let mut end = 0;
    let first = characters[0];
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err("interpolation variable name is invalid".to_owned());
    }
    while end < characters.len()
        && (characters[end].is_ascii_alphanumeric() || characters[end] == '_')
    {
        end += 1;
    }
    let name: String = characters[..end].iter().collect();
    if end == characters.len() {
        return Ok((name, String::new(), None));
    }

    let operator_start = end;
    let operator = if characters.get(end) == Some(&':')
        && matches!(characters.get(end + 1), Some('-' | '?' | '+'))
    {
        end += 2;
        characters[operator_start..end].iter().collect::<String>()
    } else if matches!(characters.get(end), Some('-' | '?' | '+')) {
        end += 1;
        characters[operator_start..end].iter().collect::<String>()
    } else {
        return Err("interpolation operator is invalid".to_owned());
    };
    let fallback = if end == characters.len() {
        None
    } else {
        Some(characters[end..].iter().collect::<String>())
    };
    Ok((name, operator, fallback))
}

#[allow(
    clippy::too_many_arguments,
    reason = "the expression, its policy, its diagnostic path, and its shared budget are all distinct"
)]
fn resolve_expression(
    name: &str,
    operator: &str,
    fallback: Option<&str>,
    values: &InterpolationValues,
    policy: InterpolationPolicy,
    path: &str,
    depth: usize,
    budget: &mut usize,
) -> Result<String, ComposeError> {
    let value = values.get(name);
    let is_set = value.is_some();
    let is_nonempty = value.is_some_and(|value| !value.is_empty());
    let use_fallback = |budget: &mut usize| -> Result<String, ComposeError> {
        fallback.map_or_else(
            || Ok(String::new()),
            |value| expand_explicit(value, values, policy, path, depth + 1, budget),
        )
    };

    match operator {
        "" => value.map_or_else(
            || {
                if policy.missing == MissingVariablePolicy::Error {
                    Err(ComposeError::new(
                        "compose_missing_interpolation",
                        format!("required variable '{name}' is not injected"),
                        None,
                        path,
                    ))
                } else {
                    Ok(String::new())
                }
            },
            |value| take_interpolated(value, budget, path),
        ),
        "-" if !is_set => use_fallback(budget),
        ":-" if !is_nonempty => use_fallback(budget),
        "?" if !is_set => Err(ComposeError::new(
            "compose_missing_interpolation",
            format!("required variable '{name}' is not injected"),
            None,
            path,
        )),
        ":?" if !is_nonempty => Err(ComposeError::new(
            "compose_missing_interpolation",
            format!("required variable '{name}' is empty"),
            None,
            path,
        )),
        "+" if is_set => use_fallback(budget),
        ":+" if is_nonempty => use_fallback(budget),
        _ => value.map_or_else(
            || Ok(String::new()),
            |value| take_interpolated(value, budget, path),
        ),
    }
}
