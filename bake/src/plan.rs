//! Inheritance resolution, target selection, and dependency-first planning.
//!
//! Every graph walk in this module is iterative and depth-bounded so an
//! untrusted document inside [`MAX_DOCUMENT_BYTES`](crate::MAX_DOCUMENT_BYTES)
//! cannot overflow the thread stack with a long inheritance or dependency
//! chain. Aggregate outputs are bounded as well: group expansion, the selected
//! target graph, variable substitution, and the materialized document each have
//! a finite budget.

use std::collections::{HashMap, HashSet};

use crate::environment::Platform;
use indexmap::IndexMap;

use crate::{
    BakeError, BakeResult,
    document::{
        BakeDocument, DEFAULT_CONTEXT, DEFAULT_DOCKERFILE, DEFAULT_NAME, Group, MAX_NAME_BYTES,
        ResolvedTarget, TargetDefinition, Variable, VariableValues, validate_name,
    },
};

/// Maximum nesting depth accepted while resolving inheritance, groups, or named
/// target contexts.
///
/// A document small enough to parse can chain tens of thousands of targets;
/// this bound keeps every iterative walk finite and predictable instead of
/// relying on the thread stack.
pub const MAX_INHERITANCE_DEPTH: usize = 64;

/// Maximum number of targets retained in one selected graph.
pub const MAX_GRAPH_TARGETS: usize = 100_000;

/// Maximum aggregate bytes produced by group expansion and materialization.
pub const MAX_EXPANDED_BYTES: usize = 4 * 1024 * 1024;

/// Maximum aggregate bytes produced by Bake variable substitution.
pub const MAX_SUBSTITUTION_BYTES: usize = 4 * 1024 * 1024;

/// A normalized document with every target inheritance chain resolved.
///
/// Normalization validates all declared targets, groups, and named target
/// contexts, even when a later selection uses only a subset. This keeps a
/// document from acquiring different validity depending on which target a
/// caller happens to request.
///
/// The fields are private: a normalized document is a validated graph, and
/// allowing a caller to edit it would let a mutation bypass the cycle and
/// resource checks performed during normalization.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NormalizedDocument {
    variables: IndexMap<String, Variable>,
    groups: IndexMap<String, Group>,
    targets: IndexMap<String, ResolvedTarget>,
}

impl NormalizedDocument {
    /// Returns declared variables in declaration order.
    #[must_use]
    pub fn variables(&self) -> &IndexMap<String, Variable> {
        &self.variables
    }

    /// Returns declared groups in declaration order.
    #[must_use]
    pub fn groups(&self) -> &IndexMap<String, Group> {
        &self.groups
    }

    /// Returns fully resolved targets in original declaration order.
    ///
    /// This is the order the targets appeared in the source document, not the
    /// dependency-first order [`TargetGraph::execution_order`] reports.
    #[must_use]
    pub fn targets(&self) -> &IndexMap<String, ResolvedTarget> {
        &self.targets
    }

    /// Returns a normalized target by name.
    #[must_use]
    pub fn target(&self, name: &str) -> Option<&ResolvedTarget> {
        self.targets.get(name)
    }

    /// Returns a declared group by name.
    #[must_use]
    pub fn group(&self, name: &str) -> Option<&Group> {
        self.groups.get(name)
    }

    /// Returns target names in original declaration order.
    pub fn target_names(&self) -> impl Iterator<Item = &str> {
        self.targets.keys().map(String::as_str)
    }

    /// Returns group names in declaration order.
    pub fn group_names(&self) -> impl Iterator<Item = &str> {
        self.groups.keys().map(String::as_str)
    }

    /// Selects targets and returns an owned dependency graph.
    ///
    /// Group names take precedence over target names, matching Docker Bake.
    /// An empty selection chooses the `default` group or target when present;
    /// otherwise it chooses all declared targets. Named `target:` contexts are
    /// added to the graph as dependencies, but inheritance bases are not added
    /// because they are merged into their consuming target rather than solved
    /// independently.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown selector, a malformed group reference,
    /// a dependency cycle, or an exceeded graph/expansion budget. Normalization
    /// normally catches cycles before this method is called, but planning keeps
    /// its own visiting/completed state so it never trusts a graph it has not
    /// walked itself.
    pub fn plan(&self, requested: &[&str]) -> BakeResult<TargetGraph> {
        self.plan_names(requested.iter().copied())
    }

    /// Selects targets using any iterator of string-like selectors.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::plan`].
    pub fn plan_names<I, S>(&self, requested: I) -> BakeResult<TargetGraph>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let requested = requested
            .into_iter()
            .map(|selector| selector.as_ref().to_owned())
            .collect();
        self.plan_owned(requested)
    }

    /// Selects targets from an owned selector collection.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::plan`].
    pub fn plan_owned(&self, requested: Vec<String>) -> BakeResult<TargetGraph> {
        let mut selectors = if requested.is_empty() {
            self.default_selectors()
        } else {
            requested
        };
        deduplicate(&mut selectors);
        if selectors.len() > MAX_GRAPH_TARGETS {
            return Err(BakeError::ResourceLimitExceeded {
                resource: "target graph",
                limit: MAX_GRAPH_TARGETS,
            });
        }

        let mut selected = Vec::new();
        let mut seen = HashSet::new();
        let mut expansion_bytes = 0usize;
        for selector in &selectors {
            self.expand_selector(selector, &mut selected, &mut seen, &mut expansion_bytes)?;
        }

        let mut targets = IndexMap::with_capacity(selected.len());
        let mut edges = IndexMap::with_capacity(selected.len());
        let mut inheritance = IndexMap::with_capacity(selected.len());
        let mut states = HashMap::new();
        for name in selected {
            self.add_target_closure(
                &name,
                &mut targets,
                &mut edges,
                &mut inheritance,
                &mut states,
            )?;
        }

        Ok(TargetGraph {
            requested: selectors,
            targets,
            edges,
            inheritance,
        })
    }

    fn default_selectors(&self) -> Vec<String> {
        if self.groups.contains_key(DEFAULT_NAME) || self.targets.contains_key(DEFAULT_NAME) {
            vec![DEFAULT_NAME.to_owned()]
        } else {
            self.targets.keys().cloned().collect()
        }
    }

    fn expand_selector(
        &self,
        selector: &str,
        selected: &mut Vec<String>,
        seen: &mut HashSet<String>,
        expansion_bytes: &mut usize,
    ) -> BakeResult<()> {
        // Selectors are names or name globs. A longer string cannot name a
        // validated target or group, and refusing it here keeps glob matching
        // inside a fixed cost.
        if selector.len() > MAX_NAME_BYTES {
            return Err(BakeError::UnknownSelection(selector.to_owned()));
        }

        if !selector.contains(['*', '?', '[']) {
            if self.groups.contains_key(selector) {
                self.expand_group(selector, selected, seen, expansion_bytes)?;
            } else if self.targets.contains_key(selector) {
                push_selected(selector.to_owned(), selected, seen, expansion_bytes)?;
            } else {
                return Err(BakeError::UnknownSelection(selector.to_owned()));
            }
            return Ok(());
        }

        let mut matches = Vec::new();
        let mut seen_names = HashSet::new();
        for name in self.groups.keys() {
            if glob_matches(selector, name) && seen_names.insert(name.clone()) {
                matches.push(name.clone());
            }
        }
        for name in self.targets.keys() {
            if glob_matches(selector, name) && seen_names.insert(name.clone()) {
                matches.push(name.clone());
            }
        }
        if matches.is_empty() {
            return Err(BakeError::UnknownSelection(selector.to_owned()));
        }
        for name in matches {
            if self.groups.contains_key(&name) {
                self.expand_group(&name, selected, seen, expansion_bytes)?;
            } else {
                push_selected(name, selected, seen, expansion_bytes)?;
            }
        }
        Ok(())
    }

    /// Expands a group without recursion, deduplicating targets as it goes.
    fn expand_group(
        &self,
        root: &str,
        selected: &mut Vec<String>,
        seen: &mut HashSet<String>,
        expansion_bytes: &mut usize,
    ) -> BakeResult<()> {
        let mut states = HashMap::new();
        let mut frames = Vec::new();
        enter_group(root, self, &mut frames, &mut states)?;

        while let Some(frame) = frames.last() {
            let name = frame.name.clone();
            let next = frame.next;
            let target = self
                .groups
                .get(&name)
                .ok_or_else(|| BakeError::MissingGroup(name.clone()))?
                .targets
                .get(next)
                .cloned();
            if let Some(target) = target {
                if let Some(frame) = frames.last_mut() {
                    frame.next += 1;
                }
                if self.groups.contains_key(&target) {
                    match states.get(&target) {
                        Some(ResolveState::Resolved) => {}
                        Some(ResolveState::Visiting) => return Err(group_cycle(&frames, &target)),
                        None => enter_group(&target, self, &mut frames, &mut states)?,
                    }
                } else if self.targets.contains_key(&target) {
                    push_selected(target, selected, seen, expansion_bytes)?;
                } else {
                    return Err(BakeError::MissingTarget(target));
                }
            } else {
                states.insert(name, ResolveState::Resolved);
                frames.pop();
            }
        }
        Ok(())
    }

    fn add_target_closure(
        &self,
        root: &str,
        targets: &mut IndexMap<String, ResolvedTarget>,
        edges: &mut IndexMap<String, Vec<String>>,
        inheritance: &mut IndexMap<String, Vec<String>>,
        states: &mut HashMap<String, ResolveState>,
    ) -> BakeResult<()> {
        match states.get(root) {
            Some(ResolveState::Resolved) => return Ok(()),
            Some(ResolveState::Visiting) => {
                return Err(BakeError::DependencyCycle {
                    trace: vec![root.to_owned(), root.to_owned()],
                });
            }
            None => {}
        }

        let mut frames = Vec::new();
        enter_closure(root, self, targets, states, &mut frames)?;

        while let Some(frame) = frames.last() {
            let name = frame.name.clone();
            let next = frame.next;
            let dependency = frame.dependencies.get(next).cloned();
            if let Some(dependency) = dependency {
                if let Some(frame) = frames.last_mut() {
                    frame.next += 1;
                }
                match states.get(&dependency) {
                    Some(ResolveState::Resolved) => {}
                    Some(ResolveState::Visiting) => {
                        return Err(closure_cycle(&frames, &dependency));
                    }
                    None => enter_closure(&dependency, self, targets, states, &mut frames)?,
                }
            } else {
                states.insert(name.clone(), ResolveState::Resolved);
                let frame = frames.pop().expect("the loop observed this frame");
                edges.insert(name.clone(), frame.dependencies);
                inheritance.insert(name, frame.inherits);
            }
        }
        Ok(())
    }
}

/// A selected, owned Bake target graph.
///
/// `edges` contains execution dependencies from named `target:` contexts.
/// `inheritance` records the direct bases used to produce each node. The graph
/// owns its targets, so it can outlive the parsed document without exposing
/// mutable parser state or builder internals. Its fields are private so the
/// validated edges and insertion order cannot be edited after construction.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TargetGraph {
    requested: Vec<String>,
    targets: IndexMap<String, ResolvedTarget>,
    edges: IndexMap<String, Vec<String>>,
    inheritance: IndexMap<String, Vec<String>>,
}

impl TargetGraph {
    /// Returns the selectors supplied by the caller, or the implicit default
    /// selection.
    #[must_use]
    pub fn requested(&self) -> &[String] {
        &self.requested
    }

    /// Returns selected target nodes and their normalized configurations.
    #[must_use]
    pub fn targets(&self) -> &IndexMap<String, ResolvedTarget> {
        &self.targets
    }

    /// Returns named-context execution edges keyed by target name.
    #[must_use]
    pub fn edges(&self) -> &IndexMap<String, Vec<String>> {
        &self.edges
    }

    /// Returns the direct inheritance edges for selected target nodes.
    #[must_use]
    pub fn inheritance(&self) -> &IndexMap<String, Vec<String>> {
        &self.inheritance
    }

    /// Returns a selected target by name.
    #[must_use]
    pub fn target(&self, name: &str) -> Option<&ResolvedTarget> {
        self.targets.get(name)
    }

    /// Returns the dependency-first execution order.
    ///
    /// This is the order a builder should execute targets so every named
    /// context dependency is ready first. It is not declaration order; see
    /// [`Self::target_names`].
    #[must_use]
    pub fn execution_order(&self) -> Vec<String> {
        let mut visited = vec![false; self.targets.len()];
        let mut order = Vec::with_capacity(self.targets.len());
        let mut stack: Vec<(usize, usize)> = Vec::new();

        for name in self.targets.keys() {
            let Some(root) = self.targets.get_index_of(name) else {
                continue;
            };
            if visited[root] {
                continue;
            }
            visited[root] = true;
            stack.push((root, 0));
            while let Some(&(index, next)) = stack.last() {
                let Some(name) = self.targets.get_index(index).map(|(name, _)| name.as_str())
                else {
                    break;
                };
                let dependencies = self.edges.get(name).map_or(&[][..], Vec::as_slice);
                if let Some(dependency) = dependencies.get(next) {
                    if let Some(frame) = stack.last_mut() {
                        frame.1 += 1;
                    }
                    if let Some(dependency) = self.targets.get_index_of(dependency)
                        && !visited[dependency]
                    {
                        visited[dependency] = true;
                        stack.push((dependency, 0));
                    }
                } else {
                    order.push(name.to_owned());
                    stack.pop();
                }
            }
        }
        order
    }

    /// Returns the selected target names in insertion order.
    ///
    /// Insertion order places a target before the dependencies it pulled in.
    /// Use [`Self::execution_order`] for the dependency-first order.
    pub fn target_names(&self) -> impl Iterator<Item = &str> {
        self.targets.keys().map(String::as_str)
    }
}

/// Normalizes all target inheritance and validates all document graphs.
///
/// # Errors
///
/// Returns an inheritance, group, named-context, depth, resource, or variable
/// error.
pub fn normalize(document: &BakeDocument) -> BakeResult<NormalizedDocument> {
    // `normalize_with_values` already materializes every declared default
    // exactly once. Collecting them here as well would clone every default
    // twice and, worse, would insert them a second time into the effective
    // value map.
    normalize_with_values(document, &VariableValues::new())
}

/// Normalizes a document with explicit variable values.
///
/// Values supplied by the caller replace declared defaults. Supplying a value
/// for an undeclared variable is rejected so typos do not silently disappear.
///
/// # Errors
///
/// Returns an inheritance, group, named-context, depth, resource, or variable
/// error.
pub fn normalize_with_values(
    document: &BakeDocument,
    values: &VariableValues,
) -> BakeResult<NormalizedDocument> {
    validate_document_names(document)?;
    validate_variable_names(document, values)?;

    // Caller values win and are copied first; a declared default is copied only
    // when the caller did not supply that name, so no default is materialized
    // twice.
    let mut effective_values = VariableValues::with_platform(values.platform());
    for (name, value) in values.iter() {
        effective_values.insert(name, value);
    }
    for (name, variable) in &document.variables {
        if let Some(default) = &variable.default
            && !values.contains_key(name)
        {
            effective_values.insert(name.clone(), default.clone());
        }
    }

    let mut resolved = IndexMap::with_capacity(document.targets.len());
    let mut states = HashMap::with_capacity(document.targets.len());
    let mut resolved_bytes = 0usize;
    for name in document.targets.keys() {
        resolve_target(
            name,
            document,
            &mut resolved,
            &mut states,
            &mut resolved_bytes,
        )?;
    }

    // Materialize in the order the targets were declared. Resolution itself is
    // necessarily base-before-child, but the normalized document and any
    // selection keep the caller's declaration order.
    let mut normalized_targets = IndexMap::with_capacity(document.targets.len());
    let mut substitution_bytes = 0usize;
    let mut expanded_bytes = 0usize;
    for name in document.targets.keys() {
        let definition = resolved
            .get(name)
            .ok_or_else(|| BakeError::MissingTarget(name.clone()))?;
        let direct_inherits = &document.targets[name].inherits;
        let materialized = materialize_target(
            name,
            direct_inherits,
            definition,
            &effective_values,
            &mut substitution_bytes,
        )?;
        expanded_bytes = expanded_bytes.saturating_add(resolved_target_bytes(&materialized));
        if expanded_bytes > MAX_EXPANDED_BYTES {
            return Err(BakeError::ResourceLimitExceeded {
                resource: "expanded target document",
                limit: MAX_EXPANDED_BYTES,
            });
        }
        normalized_targets.insert(name.clone(), materialized);
    }

    let normalized = NormalizedDocument {
        variables: document.variables.clone(),
        groups: document.groups.clone(),
        targets: normalized_targets,
    };
    validate_groups(&normalized)?;
    validate_context_graph(&normalized)?;
    Ok(normalized)
}

impl BakeDocument {
    /// Resolves inheritance and validates groups and named target contexts.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`normalize`].
    pub fn normalize(&self) -> BakeResult<NormalizedDocument> {
        normalize(self)
    }

    /// Normalizes and plans this document without a separate parse step.
    ///
    /// # Errors
    ///
    /// Returns normalization or selection errors.
    pub fn plan(&self, requested: &[&str]) -> BakeResult<TargetGraph> {
        self.normalize()?.plan(requested)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ResolveState {
    Visiting,
    Resolved,
}

struct ResolveFrame {
    name: String,
    declaration: TargetDefinition,
    merged: TargetDefinition,
    next: usize,
}

#[allow(
    clippy::too_many_lines,
    reason = "one inheritance walk keeps the frame transitions and the budget charge in view together"
)]
fn resolve_target(
    root: &str,
    document: &BakeDocument,
    resolved: &mut IndexMap<String, TargetDefinition>,
    states: &mut HashMap<String, ResolveState>,
    resolved_bytes: &mut usize,
) -> BakeResult<()> {
    match states.get(root) {
        Some(ResolveState::Resolved) => return Ok(()),
        Some(ResolveState::Visiting) => {
            return Err(BakeError::InheritanceCycle {
                trace: vec![root.to_owned(), root.to_owned()],
            });
        }
        None => {}
    }

    let declaration = document
        .targets
        .get(root)
        .cloned()
        .ok_or_else(|| BakeError::MissingTarget(root.to_owned()))?;
    states.insert(root.to_owned(), ResolveState::Visiting);
    let mut frames = vec![ResolveFrame {
        name: root.to_owned(),
        declaration,
        merged: TargetDefinition::default(),
        next: 0,
    }];

    while let Some(frame) = frames.last() {
        let name = frame.name.clone();
        let next = frame.next;
        let base = frame.declaration.inherits.get(next).cloned();
        if let Some(base) = base {
            if let Some(frame) = frames.last_mut() {
                frame.next += 1;
            }
            if !document.targets.contains_key(&base) {
                return Err(BakeError::MissingInheritance { target: name, base });
            }
            match states.get(&base) {
                Some(ResolveState::Resolved) => {
                    let base_definition = resolved
                        .get(&base)
                        .ok_or_else(|| BakeError::MissingTarget(base.clone()))?;
                    // Charge the prospective inherited bytes before the parent is
                    // cloned or merged. `merge_definition` copies every retained
                    // string of the base into this frame, so a target that inherits
                    // one large base would otherwise materialize that copy before
                    // the post-materialization limit could observe it. The
                    // prospective size is the *merged* size, not the sum of the
                    // two definitions: a base that overrides a field replaces it
                    // rather than adding to it.
                    let prospective = frames.last().map_or(0, |frame| {
                        merged_definition_bytes(&frame.merged, base_definition)
                    });
                    if resolved_bytes
                        .checked_add(prospective)
                        .is_none_or(|next| next > MAX_EXPANDED_BYTES)
                    {
                        return Err(BakeError::ResourceLimitExceeded {
                            resource: "resolved target document",
                            limit: MAX_EXPANDED_BYTES,
                        });
                    }
                    let base_definition = base_definition.clone();
                    if let Some(frame) = frames.last_mut() {
                        merge_definition(&mut frame.merged, &base_definition);
                    }
                }
                Some(ResolveState::Visiting) => {
                    return Err(inheritance_cycle(&frames, &base));
                }
                None => {
                    if frames.len() >= MAX_INHERITANCE_DEPTH {
                        return Err(BakeError::DepthLimitExceeded {
                            graph: "inheritance",
                            limit: MAX_INHERITANCE_DEPTH,
                        });
                    }
                    let base_declaration = document
                        .targets
                        .get(&base)
                        .cloned()
                        .ok_or_else(|| BakeError::MissingTarget(base.clone()))?;
                    states.insert(base.clone(), ResolveState::Visiting);
                    frames.push(ResolveFrame {
                        name: base,
                        declaration: base_declaration,
                        merged: TargetDefinition::default(),
                        next: 0,
                    });
                }
            }
        } else {
            states.insert(name.clone(), ResolveState::Resolved);
            let frame = frames.pop().expect("the loop observed this frame");
            let mut merged = frame.merged;
            merge_definition(&mut merged, &frame.declaration);
            // Charge the merged definition before it is cloned into `resolved`
            // and into the parent frame. A document whose targets all inherit
            // one large base would otherwise materialize one heap copy per
            // target before the post-materialization limit could observe it.
            let added = target_definition_bytes(&merged);
            let next =
                resolved_bytes
                    .checked_add(added)
                    .ok_or(BakeError::ResourceLimitExceeded {
                        resource: "resolved target document",
                        limit: MAX_EXPANDED_BYTES,
                    })?;
            if next > MAX_EXPANDED_BYTES {
                return Err(BakeError::ResourceLimitExceeded {
                    resource: "resolved target document",
                    limit: MAX_EXPANDED_BYTES,
                });
            }
            *resolved_bytes = next;
            if let Some(parent) = frames.last_mut() {
                // A freshly resolved base is merged into the inheriting frame
                // with the same copy `merge_definition` performs for a cached
                // base. The prospective merged size therefore has to be checked
                // against the bytes already charged before that copy happens;
                // otherwise a long chain of large targets would transiently
                // materialize one more copy than the budget allows.
                let prospective = merged_definition_bytes(&parent.merged, &merged);
                if resolved_bytes
                    .checked_add(prospective)
                    .is_none_or(|next| next > MAX_EXPANDED_BYTES)
                {
                    return Err(BakeError::ResourceLimitExceeded {
                        resource: "resolved target document",
                        limit: MAX_EXPANDED_BYTES,
                    });
                }
                merge_definition(&mut parent.merged, &merged);
            }
            resolved.insert(name.clone(), merged);
        }
    }
    Ok(())
}

fn inheritance_cycle(frames: &[ResolveFrame], repeated: &str) -> BakeError {
    let position = frames
        .iter()
        .position(|frame| frame.name == repeated)
        .unwrap_or_default();
    let mut trace = frames[position..]
        .iter()
        .map(|frame| frame.name.clone())
        .collect::<Vec<_>>();
    trace.push(repeated.to_owned());
    BakeError::InheritanceCycle { trace }
}

/// Counts every retained byte of a merged target definition.
///
/// Only owned string bytes are counted: the length of each map key and value,
/// each list entry, and each scalar field. This is the number the resolved
/// accumulator charges before a definition is copied into the resolved map, so
/// it has to see the same strings that copy allocates.
fn target_definition_bytes(definition: &TargetDefinition) -> usize {
    let mut bytes = definition
        .inherits
        .iter()
        .fold(0usize, |total, value| total.saturating_add(value.len()));
    for value in [
        &definition.context,
        &definition.dockerfile,
        &definition.target,
        &definition.description,
    ]
    .into_iter()
    .flatten()
    {
        bytes = bytes.saturating_add(value.len());
    }
    for map in [&definition.args, &definition.labels] {
        for (name, value) in map.as_ref().into_iter().flatten() {
            bytes = bytes
                .saturating_add(name.len())
                .saturating_add(value.as_ref().map_or(0, String::len));
        }
    }
    for (name, value) in definition.contexts.as_ref().into_iter().flatten() {
        bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
    }
    for list in [&definition.tags, &definition.platforms] {
        for value in list.as_ref().into_iter().flatten() {
            bytes = bytes.saturating_add(value.len());
        }
    }
    bytes
}

/// Counts every retained byte of the definition `merge_definition` would build.
///
/// This is the prospective size the resolver charges *before* it clones a
/// resolved base into an inheriting frame. It mirrors [`merge_definition`]
/// exactly — a scalar from the overlay replaces the base's, a map entry from the
/// overlay replaces the same-named base entry, and a list from the overlay
/// replaces the base's list — so a document is never refused for a merged size
/// it would not actually materialize.
///
/// `inherits` is not counted because [`merge_definition`] never copies it: the
/// merged frame keeps no inherited base names, so copying that vector would
/// charge bytes that are not retained.
fn merged_definition_bytes(base: &TargetDefinition, overlay: &TargetDefinition) -> usize {
    let mut bytes = 0usize;
    for (base_value, overlay_value) in [
        (&base.context, &overlay.context),
        (&base.dockerfile, &overlay.dockerfile),
        (&base.target, &overlay.target),
        (&base.description, &overlay.description),
    ] {
        if let Some(value) = overlay_value.as_ref().or(base_value.as_ref()) {
            bytes = bytes.saturating_add(value.len());
        }
    }
    bytes = bytes.saturating_add(merged_argument_map_bytes(
        base.args.as_ref(),
        overlay.args.as_ref(),
    ));
    bytes = bytes.saturating_add(merged_argument_map_bytes(
        base.labels.as_ref(),
        overlay.labels.as_ref(),
    ));
    bytes = bytes.saturating_add(merged_context_map_bytes(
        base.contexts.as_ref(),
        overlay.contexts.as_ref(),
    ));
    for (base_values, overlay_values) in [
        (&base.tags, &overlay.tags),
        (&base.platforms, &overlay.platforms),
    ] {
        if let Some(values) = overlay_values.as_ref().or(base_values.as_ref()) {
            for value in values {
                bytes = bytes.saturating_add(value.len());
            }
        }
    }
    bytes
}

/// Counts the bytes of a merged build-argument or label map.
fn merged_argument_map_bytes(
    base: Option<&IndexMap<String, Option<String>>>,
    overlay: Option<&IndexMap<String, Option<String>>>,
) -> usize {
    let mut bytes = 0usize;
    if let Some(base) = base {
        for (name, value) in base {
            if overlay.is_some_and(|overlay| overlay.contains_key(name)) {
                continue;
            }
            bytes = bytes.saturating_add(name.len());
            bytes = bytes.saturating_add(value.as_ref().map_or(0, String::len));
        }
    }
    if let Some(overlay) = overlay {
        for (name, value) in overlay {
            bytes = bytes.saturating_add(name.len());
            bytes = bytes.saturating_add(value.as_ref().map_or(0, String::len));
        }
    }
    bytes
}

/// Counts the bytes of a merged named-context map.
fn merged_context_map_bytes(
    base: Option<&IndexMap<String, String>>,
    overlay: Option<&IndexMap<String, String>>,
) -> usize {
    let mut bytes = 0usize;
    if let Some(base) = base {
        for name in base.keys() {
            if overlay.is_some_and(|overlay| overlay.contains_key(name)) {
                continue;
            }
            bytes = bytes.saturating_add(name.len());
            bytes = bytes.saturating_add(base[name].len());
        }
    }
    if let Some(overlay) = overlay {
        for (name, value) in overlay {
            bytes = bytes.saturating_add(name.len());
            bytes = bytes.saturating_add(value.len());
        }
    }
    bytes
}

fn merge_definition(base: &mut TargetDefinition, overlay: &TargetDefinition) {
    if let Some(context) = &overlay.context {
        base.context = Some(context.clone());
    }
    if let Some(dockerfile) = &overlay.dockerfile {
        base.dockerfile = Some(dockerfile.clone());
    }
    if let Some(args) = &overlay.args {
        let destination = base.args.get_or_insert_with(IndexMap::new);
        for (name, value) in args {
            destination.insert(name.clone(), value.clone());
        }
    }
    if let Some(labels) = &overlay.labels {
        let destination = base.labels.get_or_insert_with(IndexMap::new);
        for (name, value) in labels {
            destination.insert(name.clone(), value.clone());
        }
    }
    if let Some(contexts) = &overlay.contexts {
        let destination = base.contexts.get_or_insert_with(IndexMap::new);
        for (name, value) in contexts {
            destination.insert(name.clone(), value.clone());
        }
    }
    if let Some(tags) = &overlay.tags {
        base.tags = Some(tags.clone());
    }
    if let Some(platforms) = &overlay.platforms {
        base.platforms = Some(platforms.clone());
    }
    if let Some(target) = &overlay.target {
        base.target = Some(target.clone());
    }
    if let Some(no_cache) = overlay.no_cache {
        base.no_cache = Some(no_cache);
    }
    if let Some(pull) = overlay.pull {
        base.pull = Some(pull);
    }
    if let Some(description) = &overlay.description {
        base.description = Some(description.clone());
    }
}

fn validate_document_names(document: &BakeDocument) -> BakeResult<()> {
    for name in document.variables.keys() {
        validate_name("variable", name)?;
    }
    for name in document.groups.keys() {
        validate_name("group", name)?;
    }
    for name in document.targets.keys() {
        validate_name("target", name)?;
    }
    Ok(())
}

fn validate_variable_names(document: &BakeDocument, values: &VariableValues) -> BakeResult<()> {
    for (name, _) in values.iter() {
        let declared = if values.platform() == Platform::Windows {
            document
                .variables
                .keys()
                .any(|declared| declared.eq_ignore_ascii_case(name))
        } else {
            document.variables.contains_key(name)
        };
        if !declared {
            return Err(BakeError::UnresolvedVariable(name.to_owned()));
        }
    }
    Ok(())
}

fn validate_groups(document: &NormalizedDocument) -> BakeResult<()> {
    let mut states = HashMap::with_capacity(document.groups.len());
    for name in document.groups.keys() {
        validate_group(name, document, &mut states)?;
    }
    Ok(())
}

struct GroupFrame {
    name: String,
    next: usize,
}

fn enter_group(
    name: &str,
    document: &NormalizedDocument,
    frames: &mut Vec<GroupFrame>,
    states: &mut HashMap<String, ResolveState>,
) -> BakeResult<()> {
    if frames.len() >= MAX_INHERITANCE_DEPTH {
        return Err(BakeError::DepthLimitExceeded {
            graph: "group",
            limit: MAX_INHERITANCE_DEPTH,
        });
    }
    if !document.groups.contains_key(name) {
        return Err(BakeError::MissingGroup(name.to_owned()));
    }
    states.insert(name.to_owned(), ResolveState::Visiting);
    frames.push(GroupFrame {
        name: name.to_owned(),
        next: 0,
    });
    Ok(())
}

fn group_cycle(frames: &[GroupFrame], repeated: &str) -> BakeError {
    let position = frames
        .iter()
        .position(|frame| frame.name == repeated)
        .unwrap_or_default();
    let mut trace = frames[position..]
        .iter()
        .map(|frame| frame.name.clone())
        .collect::<Vec<_>>();
    trace.push(repeated.to_owned());
    BakeError::GroupCycle { trace }
}

fn validate_group(
    root: &str,
    document: &NormalizedDocument,
    states: &mut HashMap<String, ResolveState>,
) -> BakeResult<()> {
    match states.get(root) {
        Some(ResolveState::Resolved) => return Ok(()),
        Some(ResolveState::Visiting) => {
            return Err(BakeError::GroupCycle {
                trace: vec![root.to_owned(), root.to_owned()],
            });
        }
        None => {}
    }

    let mut frames = Vec::new();
    enter_group(root, document, &mut frames, states)?;
    while let Some(frame) = frames.last() {
        let name = frame.name.clone();
        let next = frame.next;
        let target = document
            .groups
            .get(&name)
            .ok_or_else(|| BakeError::MissingGroup(name.clone()))?
            .targets
            .get(next)
            .cloned();
        if let Some(target) = target {
            if let Some(frame) = frames.last_mut() {
                frame.next += 1;
            }
            if document.groups.contains_key(&target) {
                match states.get(&target) {
                    Some(ResolveState::Resolved) => {}
                    Some(ResolveState::Visiting) => return Err(group_cycle(&frames, &target)),
                    None => enter_group(&target, document, &mut frames, states)?,
                }
            } else if !document.targets.contains_key(&target) {
                return Err(BakeError::MissingTarget(target));
            }
        } else {
            states.insert(name, ResolveState::Resolved);
            frames.pop();
        }
    }
    Ok(())
}

fn validate_context_graph(document: &NormalizedDocument) -> BakeResult<()> {
    let mut states = HashMap::with_capacity(document.targets.len());
    for name in document.targets.keys() {
        validate_context_target(name, document, &mut states)?;
    }
    Ok(())
}

struct ContextFrame {
    name: String,
    dependencies: Vec<String>,
    next: usize,
}

fn enter_context(
    name: &str,
    document: &NormalizedDocument,
    frames: &mut Vec<ContextFrame>,
    states: &mut HashMap<String, ResolveState>,
) -> BakeResult<()> {
    if frames.len() >= MAX_INHERITANCE_DEPTH {
        return Err(BakeError::DepthLimitExceeded {
            graph: "dependency",
            limit: MAX_INHERITANCE_DEPTH,
        });
    }
    let target = document
        .targets
        .get(name)
        .ok_or_else(|| BakeError::MissingTarget(name.to_owned()))?;
    let dependencies = target_dependencies(name, target)?;
    states.insert(name.to_owned(), ResolveState::Visiting);
    frames.push(ContextFrame {
        name: name.to_owned(),
        dependencies,
        next: 0,
    });
    Ok(())
}

fn dependency_cycle(frames: &[ContextFrame], repeated: &str) -> BakeError {
    let position = frames
        .iter()
        .position(|frame| frame.name == repeated)
        .unwrap_or_default();
    let mut trace = frames[position..]
        .iter()
        .map(|frame| frame.name.clone())
        .collect::<Vec<_>>();
    trace.push(repeated.to_owned());
    BakeError::DependencyCycle { trace }
}

fn validate_context_target(
    root: &str,
    document: &NormalizedDocument,
    states: &mut HashMap<String, ResolveState>,
) -> BakeResult<()> {
    match states.get(root) {
        Some(ResolveState::Resolved) => return Ok(()),
        Some(ResolveState::Visiting) => {
            return Err(BakeError::DependencyCycle {
                trace: vec![root.to_owned(), root.to_owned()],
            });
        }
        None => {}
    }

    let mut frames = Vec::new();
    enter_context(root, document, &mut frames, states)?;
    while let Some(frame) = frames.last() {
        let name = frame.name.clone();
        let next = frame.next;
        let dependency = frame.dependencies.get(next).cloned();
        if let Some(dependency) = dependency {
            if let Some(frame) = frames.last_mut() {
                frame.next += 1;
            }
            match states.get(&dependency) {
                Some(ResolveState::Resolved) => {}
                Some(ResolveState::Visiting) => {
                    return Err(dependency_cycle(&frames, &dependency));
                }
                None => enter_context(&dependency, document, &mut frames, states)?,
            }
        } else {
            states.insert(name, ResolveState::Resolved);
            frames.pop();
        }
    }
    Ok(())
}

struct ClosureFrame {
    name: String,
    dependencies: Vec<String>,
    inherits: Vec<String>,
    next: usize,
}

fn closure_cycle(frames: &[ClosureFrame], repeated: &str) -> BakeError {
    let position = frames
        .iter()
        .position(|frame| frame.name == repeated)
        .unwrap_or_default();
    let mut trace = frames[position..]
        .iter()
        .map(|frame| frame.name.clone())
        .collect::<Vec<_>>();
    trace.push(repeated.to_owned());
    BakeError::DependencyCycle { trace }
}

fn enter_closure(
    name: &str,
    document: &NormalizedDocument,
    targets: &mut IndexMap<String, ResolvedTarget>,
    states: &mut HashMap<String, ResolveState>,
    frames: &mut Vec<ClosureFrame>,
) -> BakeResult<()> {
    if frames.len() >= MAX_INHERITANCE_DEPTH {
        return Err(BakeError::DepthLimitExceeded {
            graph: "dependency",
            limit: MAX_INHERITANCE_DEPTH,
        });
    }
    if targets.len() >= MAX_GRAPH_TARGETS {
        return Err(BakeError::ResourceLimitExceeded {
            resource: "target graph",
            limit: MAX_GRAPH_TARGETS,
        });
    }
    let target = document
        .targets
        .get(name)
        .ok_or_else(|| BakeError::MissingTarget(name.to_owned()))?;
    let dependencies = target_dependencies(name, target)?;
    targets.insert(name.to_owned(), target.clone());
    states.insert(name.to_owned(), ResolveState::Visiting);
    frames.push(ClosureFrame {
        name: name.to_owned(),
        dependencies,
        inherits: target.inherits.clone(),
        next: 0,
    });
    Ok(())
}

fn target_dependencies(target_name: &str, target: &ResolvedTarget) -> BakeResult<Vec<String>> {
    let mut dependencies = Vec::new();
    for reference in target.contexts.values() {
        let Some(dependency) = reference.strip_prefix("target:") else {
            continue;
        };
        if validate_name("target", dependency).is_err() {
            return Err(BakeError::InvalidTargetReference {
                target: target_name.to_owned(),
                reference: reference.clone(),
            });
        }
        if !dependencies.iter().any(|item| item == dependency) {
            dependencies.push(dependency.to_owned());
        }
    }
    Ok(dependencies)
}

fn materialize_target(
    name: &str,
    direct_inherits: &[String],
    definition: &TargetDefinition,
    values: &VariableValues,
    substitution_bytes: &mut usize,
) -> BakeResult<ResolvedTarget> {
    let context = definition
        .context
        .as_deref()
        .filter(|value| !value.is_empty())
        .map_or(Ok(DEFAULT_CONTEXT.to_owned()), |value| {
            expand_string(value, values, substitution_bytes)
        })?;
    let dockerfile = definition
        .dockerfile
        .as_deref()
        .filter(|value| !value.is_empty())
        .map_or(Ok(DEFAULT_DOCKERFILE.to_owned()), |value| {
            expand_string(value, values, substitution_bytes)
        })?;
    Ok(ResolvedTarget {
        name: name.to_owned(),
        inherits: direct_inherits.to_vec(),
        context,
        dockerfile,
        args: expand_optional_map(definition.args.clone(), values, substitution_bytes)?,
        labels: expand_optional_map(definition.labels.clone(), values, substitution_bytes)?,
        contexts: expand_map(definition.contexts.clone(), values, substitution_bytes)?,
        tags: expand_list(definition.tags.clone(), values, substitution_bytes)?,
        platforms: expand_list(definition.platforms.clone(), values, substitution_bytes)?,
        target: expand_optional(definition.target.clone(), values, substitution_bytes)?,
        no_cache: definition.no_cache.unwrap_or(false),
        pull: definition.pull.unwrap_or(false),
        description: definition.description.clone(),
    })
}

fn resolved_target_bytes(target: &ResolvedTarget) -> usize {
    let mut bytes = target.name.len()
        + target.context.len()
        + target.dockerfile.len()
        + target.description.as_ref().map_or(0, String::len)
        + target.target.as_ref().map_or(0, String::len);
    for value in target
        .inherits
        .iter()
        .chain(&target.tags)
        .chain(&target.platforms)
    {
        bytes = bytes.saturating_add(value.len());
    }
    for (name, value) in target.args.iter().chain(&target.labels) {
        bytes = bytes
            .saturating_add(name.len())
            .saturating_add(value.as_ref().map_or(0, String::len));
    }
    for (name, value) in &target.contexts {
        bytes = bytes.saturating_add(name.len()).saturating_add(value.len());
    }
    bytes
}

fn push_selected(
    name: String,
    selected: &mut Vec<String>,
    seen: &mut HashSet<String>,
    expansion_bytes: &mut usize,
) -> BakeResult<()> {
    if !seen.insert(name.clone()) {
        return Ok(());
    }
    if selected.len() >= MAX_GRAPH_TARGETS {
        return Err(BakeError::ResourceLimitExceeded {
            resource: "target graph",
            limit: MAX_GRAPH_TARGETS,
        });
    }
    let next = expansion_bytes.saturating_add(name.len());
    if next > MAX_EXPANDED_BYTES {
        return Err(BakeError::ResourceLimitExceeded {
            resource: "group expansion",
            limit: MAX_EXPANDED_BYTES,
        });
    }
    *expansion_bytes = next;
    selected.push(name);
    Ok(())
}

fn deduplicate(values: &mut Vec<String>) {
    let mut seen = HashSet::with_capacity(values.len());
    values.retain(|value| seen.insert(value.clone()));
}

/// One compiled glob token. Character classes are parsed once so matching is a
/// linear-space two-row dynamic program rather than a recursive walk.
enum GlobToken {
    Literal(char),
    Any,
    Star,
    Class(CharacterClass),
    Never,
}

struct CharacterClass {
    negated: bool,
    ranges: Vec<(char, char)>,
}

fn compile_glob(pattern: &str) -> Vec<GlobToken> {
    let characters: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < characters.len() {
        match characters[index] {
            '*' => {
                tokens.push(GlobToken::Star);
                index += 1;
            }
            '?' => {
                tokens.push(GlobToken::Any);
                index += 1;
            }
            '[' => {
                if let Some((length, class)) = parse_character_class(&characters, index) {
                    tokens.push(GlobToken::Class(class));
                    index += length;
                } else {
                    tokens.push(GlobToken::Never);
                    index += 1;
                }
            }
            literal => {
                tokens.push(GlobToken::Literal(literal));
                index += 1;
            }
        }
    }
    tokens
}

fn parse_character_class(pattern: &[char], start: usize) -> Option<(usize, CharacterClass)> {
    if pattern.get(start) != Some(&'[') {
        return None;
    }
    let mut index = start + 1;
    let negated = matches!(pattern.get(index), Some('!' | '^'));
    if negated {
        index += 1;
    }
    let class_start = index;
    while index < pattern.len() && pattern[index] != ']' {
        index += 1;
    }
    if index == class_start || index >= pattern.len() {
        return None;
    }

    let mut ranges = Vec::new();
    let mut item_start = class_start;
    while item_start < index {
        let item_end = if item_start + 2 < index && pattern[item_start + 1] == '-' {
            item_start + 2
        } else {
            item_start
        };
        ranges.push((pattern[item_start], pattern[item_end]));
        item_start = item_end + 1;
    }
    Some((index - start + 1, CharacterClass { negated, ranges }))
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    // Names and selectors are capped by `validate_name` and `expand_selector`.
    // The guard keeps direct callers from turning the matcher into a large
    // allocation or a long loop.
    if pattern.len() > MAX_NAME_BYTES || value.len() > MAX_NAME_BYTES {
        return false;
    }

    let tokens = compile_glob(pattern);
    let characters: Vec<char> = value.chars().collect();
    let mut previous = vec![false; characters.len() + 1];
    let mut current = vec![false; characters.len() + 1];
    previous[0] = true;

    for token in &tokens {
        current.fill(false);
        match token {
            GlobToken::Star => {
                if let Some(first) = current.first_mut() {
                    *first = previous[0];
                }
                for index in 1..=characters.len() {
                    current[index] = previous[index] || current[index - 1];
                }
            }
            GlobToken::Any => {
                let length = characters.len();
                if length > 0 {
                    current[1..=length].copy_from_slice(&previous[..length]);
                }
            }
            GlobToken::Literal(expected) => {
                for index in 1..=characters.len() {
                    current[index] = previous[index - 1] && characters[index - 1] == *expected;
                }
            }
            GlobToken::Class(class) => {
                for index in 1..=characters.len() {
                    let matches = class.ranges.iter().any(|&(first, last)| {
                        first <= characters[index - 1] && characters[index - 1] <= last
                    });
                    current[index] = previous[index - 1] && matches != class.negated;
                }
            }
            GlobToken::Never => {}
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[characters.len()]
}

fn expand_string(value: &str, values: &VariableValues, used: &mut usize) -> BakeResult<String> {
    let mut output = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("${") {
        push_bounded(&mut output, &rest[..start], used)?;
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find('}') else {
            push_bounded(&mut output, &rest[start..], used)?;
            return Ok(output);
        };
        let name = &after_start[..end];
        if name.is_empty() {
            let literal = &rest[start..=(start + 2 + end)];
            push_bounded(&mut output, literal, used)?;
        } else if let Some(replacement) = values.get(name) {
            push_bounded(&mut output, replacement, used)?;
        } else {
            return Err(BakeError::UnresolvedVariable(name.to_owned()));
        }
        rest = &after_start[end + 1..];
    }
    push_bounded(&mut output, rest, used)?;
    Ok(output)
}

fn push_bounded(output: &mut String, piece: &str, used: &mut usize) -> BakeResult<()> {
    let next = used.saturating_add(piece.len());
    if next > MAX_SUBSTITUTION_BYTES {
        return Err(BakeError::ResourceLimitExceeded {
            resource: "variable substitution",
            limit: MAX_SUBSTITUTION_BYTES,
        });
    }
    *used = next;
    output.push_str(piece);
    Ok(())
}

fn expand_optional(
    value: Option<String>,
    values: &VariableValues,
    used: &mut usize,
) -> BakeResult<Option<String>> {
    value
        .map(|value| expand_string(&value, values, used))
        .transpose()
}

fn expand_map(
    values: Option<IndexMap<String, String>>,
    variables: &VariableValues,
    used: &mut usize,
) -> BakeResult<IndexMap<String, String>> {
    values
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value)| expand_string(&value, variables, used).map(|value| (name, value)))
        .collect()
}

fn expand_optional_map(
    values: Option<IndexMap<String, Option<String>>>,
    variables: &VariableValues,
    used: &mut usize,
) -> BakeResult<IndexMap<String, Option<String>>> {
    values
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value)| {
            value
                .map_or(Ok(None), |value| {
                    expand_string(&value, variables, used).map(Some)
                })
                .map(|value| (name, value))
        })
        .collect()
}

fn expand_list(
    values: Option<Vec<String>>,
    variables: &VariableValues,
    used: &mut usize,
) -> BakeResult<Vec<String>> {
    let values = values.unwrap_or_default();
    let mut normalized = Vec::with_capacity(values.len());
    for value in values {
        let value = expand_string(&value, variables, used)?;
        if value.is_empty() || normalized.iter().any(|item| item == &value) {
            continue;
        }
        normalized.push(value);
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use indexmap::{IndexMap, indexmap};

    use super::{
        MAX_EXPANDED_BYTES, MAX_NAME_BYTES, NormalizedDocument, ResolvedTarget, VariableValues,
        glob_matches, merge_definition, merged_definition_bytes, normalize_with_values,
        target_definition_bytes,
    };
    use crate::{BakeError, MAX_DOCUMENT_BYTES, TargetDefinition, parse_json};

    #[test]
    fn resolves_multiple_bases_from_left_to_right() {
        let document = parse_json(
            r#"{
                "target": {
                    "first": {"args": {"VALUE": "first", "KEEP": "yes"}},
                    "second": {"args": {"VALUE": "second"}},
                    "result": {"inherits": ["first", "second"]}
                }
            }"#,
        )
        .expect("valid document");
        let normalized = document.normalize().expect("normalization");
        let target = &normalized.targets["result"];
        assert_eq!(target.args["VALUE"], Some("second".to_owned()));
        assert_eq!(target.args["KEEP"], Some("yes".to_owned()));
    }

    #[test]
    fn reports_missing_inheritance_bases() {
        let document =
            parse_json(r#"{"target":{"app":{"inherits":["missing"]}}}"#).expect("valid JSON shape");
        assert_eq!(
            document.normalize(),
            Err(BakeError::MissingInheritance {
                target: "app".to_owned(),
                base: "missing".to_owned(),
            })
        );
    }

    #[test]
    fn expands_declared_bake_variables_after_parsing() {
        let document = parse_json(
            r#"{
                "variable": {"TAG": {"default": "latest"}},
                "target": {"app": {"tags": ["example/app:${TAG}"]}}
            }"#,
        )
        .expect("valid document");
        let normalized = document.normalize().expect("normalization");
        assert_eq!(normalized.targets["app"].tags, ["example/app:latest"]);
    }

    #[test]
    fn rejects_unresolved_variables() {
        let document =
            parse_json(r#"{"target":{"app":{"tags":["${MISSING}"]}}}"#).expect("valid JSON shape");
        assert!(matches!(
            document.normalize(),
            Err(BakeError::UnresolvedVariable(name)) if name == "MISSING"
        ));
    }

    #[test]
    fn explicit_variable_values_override_only_the_selected_defaults() {
        let document = parse_json(
            r#"{
                "variable": {
                    "REGISTRY": {"default": "registry.example"},
                    "TAG": {"default": "latest"}
                },
                "target": {"app": {"tags": ["${REGISTRY}/app:${TAG}"]}}
            }"#,
        )
        .expect("valid document");
        let mut values = VariableValues::new();
        values.insert("TAG", "dev");
        let normalized = normalize_with_values(&document, &values).expect("normalization");
        assert_eq!(normalized.targets["app"].tags, ["registry.example/app:dev"]);
    }

    #[test]
    fn rejects_extra_variable_values() {
        let document = parse_json(r#"{"target":{"app":{}}}"#).expect("valid document");
        let mut values = VariableValues::new();
        values.insert("UNKNOWN", "value");
        assert!(matches!(
            normalize_with_values(&document, &values),
            Err(BakeError::UnresolvedVariable(name)) if name == "UNKNOWN"
        ));
    }

    #[test]
    fn expands_null_argument_values_without_dropping_the_key() {
        let document =
            parse_json(r#"{"target":{"app":{"args":{"PRESENT":"value","DEFAULT":null}}}}"#)
                .expect("valid document");
        let normalized = document.normalize().expect("normalization");
        let args = indexmap! {
            "PRESENT".to_owned() => Some("value".to_owned()),
            "DEFAULT".to_owned() => None,
        };
        assert_eq!(normalized.targets["app"].args, args);
    }

    #[test]
    fn glob_matching_handles_stars_question_marks_and_classes() {
        assert!(glob_matches("web-*", "web-api"));
        assert!(glob_matches("web-?", "web-a"));
        assert!(!glob_matches("web-?", "web-api"));
        assert!(glob_matches("web-[ab]", "web-a"));
        assert!(!glob_matches("web-[ab]", "web-c"));
        assert!(glob_matches("web-[!a]", "web-b"));
        assert!(glob_matches("web-[a-c]", "web-b"));
        assert!(!glob_matches("web-[a-c]", "web-d"));
        assert!(glob_matches("web-[!a-c]x", "web-dx"));
        assert!(glob_matches("a*b*c", "aXXXbYYYc"));
        assert!(!glob_matches("a*b*c", "aXXXbYYY"));
    }

    #[test]
    fn glob_matching_is_bounded_for_oversized_inputs() {
        let oversized = "a".repeat(MAX_NAME_BYTES + 1);
        assert!(!glob_matches(&oversized, &oversized));
        assert!(!glob_matches("*", &oversized));
    }

    #[test]
    fn normalization_rejects_expansion_before_materializing_every_target() {
        // One large base and many single-line inheritors: under a megabyte of
        // JSON, but the resolved form would be far past the expanded budget if
        // every inheritance copy were allocated first and measured afterwards.
        let description = "x".repeat(64 * 1024);
        let mut source = format!(r#"{{"target":{{"base":{{"description":"{description}"}}"#);
        for index in 0..200 {
            let _ = write!(source, r#","child{index}":{{"inherits":["base"]}}"#);
        }
        source.push_str("}}");
        assert!(source.len() < MAX_DOCUMENT_BYTES);
        let document = parse_json(&source).expect("valid JSON shape");

        let error = BakeError::ResourceLimitExceeded {
            resource: "resolved target document",
            limit: MAX_EXPANDED_BYTES,
        };
        assert_eq!(document.normalize(), Err(error.clone()));
        assert_eq!(document.plan(&["child199"]), Err(error));
    }

    #[test]
    fn an_inherited_definition_is_charged_before_it_is_merged() {
        // Sixty-seven inheritors of one 60 KiB base fill the expanded budget
        // without exceeding it. The last target then inherits that base and
        // overrides the description, which would leave a tiny *merged*
        // definition — but the parent is cloned into the frame before the
        // override replaces it, so the prospective merged size is what has to
        // fit the remaining bytes. Charging only after the merge would let this
        // document through while it transiently materialized one more copy.
        let description = "x".repeat(60 * 1024);
        let mut source = format!(r#"{{"target":{{"base":{{"description":"{description}"}}"#);
        for index in 0..67 {
            let _ = write!(source, r#","child{index}":{{"inherits":["base"]}}"#);
        }
        source.push_str(r#","override":{"inherits":["base"],"description":"tiny"}}}"#);
        assert!(source.len() < MAX_DOCUMENT_BYTES);
        let document = parse_json(&source).expect("valid JSON shape");
        assert_eq!(
            document.normalize(),
            Err(BakeError::ResourceLimitExceeded {
                resource: "resolved target document",
                limit: MAX_EXPANDED_BYTES,
            })
        );
    }

    #[test]
    fn a_freshly_resolved_base_is_charged_before_it_is_merged() {
        // The chain is declared child-first, so the walk that resolves `child`
        // reaches every level before any of them is cached and each level takes
        // the fresh-resolution path rather than the cached-base path. Six
        // 640 KiB targets are charged one after another and still fit the
        // budget; merging the last of them into the child's frame would
        // transiently materialize a seventh copy. The child's own override
        // keeps its merged definition tiny and the materialized document stays
        // under the expanded budget, so only the prospective charge before that
        // merge can refuse this document.
        let description = "x".repeat(640 * 1024);
        let source = format!(
            concat!(
                r#"{{"target":{{"child":{{"inherits":["level5"],"description":"tiny"}},"#,
                r#""level5":{{"inherits":["level4"]}},"#,
                r#""level4":{{"inherits":["level3"]}},"#,
                r#""level3":{{"inherits":["level2"]}},"#,
                r#""level2":{{"inherits":["level1"]}},"#,
                r#""level1":{{"inherits":["base"]}},"#,
                r#""base":{{"description":"{0}"}}}}}}"#
            ),
            description
        );
        assert!(source.len() < MAX_DOCUMENT_BYTES);
        let document = parse_json(&source).expect("valid JSON shape");
        assert_eq!(
            document.normalize(),
            Err(BakeError::ResourceLimitExceeded {
                resource: "resolved target document",
                limit: MAX_EXPANDED_BYTES,
            })
        );
    }

    #[test]
    fn the_prospective_merge_size_matches_the_materialized_merge() {
        // Every field kind is exercised, including a build argument and a label
        // that the overlay replaces, and a context the overlay replaces, so the
        // prospective accounting cannot drift from what merging retains.
        let mut base = TargetDefinition {
            inherits: vec!["ignored".to_owned()],
            context: Some(".".to_owned()),
            dockerfile: Some("Dockerfile".to_owned()),
            args: Some(indexmap! {
                "KEEP".to_owned() => Some("kept".to_owned()),
                "REPLACED".to_owned() => Some("old".to_owned()),
                "DEFAULTED".to_owned() => None,
            }),
            labels: Some(indexmap! {
                "org.example.label".to_owned() => Some("value".to_owned()),
            }),
            contexts: Some(indexmap! {
                "one".to_owned() => "target:one".to_owned(),
            }),
            tags: Some(vec!["base:1".to_owned()]),
            platforms: Some(vec!["linux/amd64".to_owned()]),
            target: Some("base-stage".to_owned()),
            no_cache: Some(true),
            pull: Some(false),
            description: Some("base".to_owned()),
        };
        let overlay = TargetDefinition {
            context: Some("src".to_owned()),
            args: Some(indexmap! {
                "REPLACED".to_owned() => Some("new".to_owned()),
                "ADDED".to_owned() => Some("added".to_owned()),
            }),
            contexts: Some(indexmap! {
                "two".to_owned() => "target:two".to_owned(),
            }),
            tags: Some(vec!["child:1".to_owned(), "child:2".to_owned()]),
            platforms: Some(vec!["linux/arm64".to_owned()]),
            description: Some("child".to_owned()),
            ..TargetDefinition::default()
        };

        let prospective = merged_definition_bytes(&base, &overlay);
        merge_definition(&mut base, &overlay);
        // The merged frame keeps no inherited base names, so the prospective
        // count (which excludes them) is exactly the merged definition's bytes
        // without the declaration's own `inherits` vector.
        let inherited_bytes = base.inherits.iter().map(String::len).sum::<usize>();
        assert_eq!(
            prospective,
            target_definition_bytes(&base) - inherited_bytes
        );
    }

    #[test]
    fn planning_detects_cycles_without_trusting_prior_normalization() {
        let mut document = NormalizedDocument::default();
        document.targets.insert(
            "first".to_owned(),
            ResolvedTarget {
                name: "first".to_owned(),
                inherits: Vec::new(),
                context: ".".to_owned(),
                dockerfile: "Dockerfile".to_owned(),
                args: IndexMap::new(),
                labels: IndexMap::new(),
                contexts: indexmap! { "next".to_owned() => "target:second".to_owned() },
                tags: Vec::new(),
                platforms: Vec::new(),
                target: None,
                no_cache: false,
                pull: false,
                description: None,
            },
        );
        document.targets.insert(
            "second".to_owned(),
            ResolvedTarget {
                name: "second".to_owned(),
                inherits: Vec::new(),
                context: ".".to_owned(),
                dockerfile: "Dockerfile".to_owned(),
                args: IndexMap::new(),
                labels: IndexMap::new(),
                contexts: indexmap! { "next".to_owned() => "target:first".to_owned() },
                tags: Vec::new(),
                platforms: Vec::new(),
                target: None,
                no_cache: false,
                pull: false,
                description: None,
            },
        );

        assert_eq!(
            document.plan(&["first"]),
            Err(BakeError::DependencyCycle {
                trace: vec!["first".to_owned(), "second".to_owned(), "first".to_owned()]
            })
        );
    }
}
