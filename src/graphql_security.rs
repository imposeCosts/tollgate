use anyhow::Result;
use bytes::Bytes as HttpBodyBytes;
use graphql_parser::query::{Definition, Document, OperationDefinition, Selection, SelectionSet};
use http::{header, Request};
use hyper::Body;
use memchr::memmem;
use percent_encoding::percent_decode_str;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub struct GraphqlSecurityConfig {
    pub enabled: bool,
    /// If true, block requests that are not targeting GraphQL endpoints.
    ///
    /// This is useful when the proxy is intended to expose only GraphQL, and you
    /// want to reject REST/other endpoints early.
    pub block_non_graphql_paths: bool,
    pub block_introspection: bool,
    /// If set and present on the request, introspection blocking is bypassed.
    pub allow_introspection_header: Option<String>,
    /// Allow GraphQL-over-GET requests (default should typically be false).
    pub allow_get: bool,
    /// If true, block requests targeting the `/graphiql` path (interactive schema explorer).
    pub block_graphiql: bool,
    pub max_query_bytes: Option<usize>,
    /// Maximum number of GraphQL lexer tokens in the query document. Distinct from
    /// `max_query_bytes`: a compact document can still contain a pathological number of
    /// tokens (e.g. many short aliases/punctuators), which is what drives parser CPU/heap
    /// usage rather than raw byte size.
    pub max_tokens: Option<usize>,
    pub max_depth: Option<usize>,
    pub max_aliases: Option<usize>,
    pub max_directives: Option<usize>,
    pub max_cost: Option<usize>,
    // Cost model tuning (roughly aligned with graphql-armor cost-limit defaults)
    pub cost_scalar_cost: usize,
    pub cost_object_cost: usize,
    pub cost_depth_cost_factor: f64,
    pub cost_flatten_fragments: bool,
    pub cost_ignore_introspection: bool,
    pub cost_fragment_recursion_cost: usize,
    /// Maximum size of the `variables` JSON value, in bytes (approx; computed by JSON re-serialization).
    pub max_variables_bytes: Option<usize>,
    /// Maximum nesting depth of the `variables` JSON value.
    pub max_variables_depth: Option<usize>,
    /// Maximum number of object keys in the `variables` JSON value (total across all objects).
    pub max_variables_keys: Option<usize>,
    /// Maximum length of any array inside the `variables` JSON value.
    pub max_variables_array_len: Option<usize>,
    pub block_batch: bool,
    /// Maximum number of operations in a batched JSON request.
    pub max_batch_operations: Option<usize>,
    /// If true, block requests that look like GraphQL but fail GraphQL parsing.
    pub block_invalid_query: bool,
    /// If true, strip "Did you mean ..." suggestions from GraphQL error messages in JSON responses.
    pub block_field_suggestions: bool,
    /// Maximum response body bytes to buffer for suggestion stripping.
    pub max_response_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct GraphqlMatch {
    pub matched: bool,
    pub reason: Option<&'static str>,
}

impl GraphqlMatch {
    pub fn no_match() -> Self {
        Self {
            matched: false,
            reason: None,
        }
    }

    pub fn matched(reason: &'static str) -> Self {
        Self {
            matched: true,
            reason: Some(reason),
        }
    }
}

fn contains_introspection_bytes(haystack: &[u8]) -> bool {
    // Avoid false positives like "__typename" (which contains "__type" as a prefix), and
    // like a custom field/identifier that merely *ends* with "__type"/"__schema"
    // (e.g. "custom__type(" or "foo__schema:") -- both the byte before and the byte after
    // the matched token must be a non-identifier boundary (or start/end of buffer) for it
    // to count as the real `__schema`/`__type` introspection field.
    fn is_ident_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn has_token(h: &[u8], token: &[u8]) -> bool {
        let mut start = 0usize;
        while let Some(pos) = memmem::find(&h[start..], token) {
            let at = start + pos;
            let prev = if at == 0 {
                None
            } else {
                h.get(at - 1).copied()
            };
            let is_prev_boundary = prev.is_none_or(|b| !is_ident_byte(b));

            let next = h.get(at + token.len()).copied();
            let is_next_boundary = next.is_none()
                || matches!(next, Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r'))
                || matches!(
                    next,
                    Some(b'(')
                        | Some(b'{')
                        | Some(b'}')
                        | Some(b'[')
                        | Some(b']')
                        | Some(b':')
                        | Some(b',')
                        | Some(b')')
                );
            if is_prev_boundary && is_next_boundary {
                return true;
            }
            start = at + token.len();
        }
        false
    }

    has_token(haystack, b"__schema") || has_token(haystack, b"__type")
}

/// Every query document in the URL. Repeated `query` parameters are all returned: servers differ
/// on whether the first or the last one counts.
fn extract_queries_from_get(req: &Request<Body>) -> Vec<String> {
    let Some(raw) = req.uri().query() else {
        return Vec::new();
    };

    // Standard GraphQL over GET: ?query=<document>
    let queries: Vec<String> = url::form_urlencoded::parse(raw.as_bytes())
        .filter(|(k, _)| k == "query")
        .map(|(_, v)| v.into_owned())
        .collect();
    if !queries.is_empty() {
        return queries;
    }

    // Some tools send the entire GraphQL request JSON in the query string (e.g. ?{"query":"..."}).
    // Best-effort: percent-decode the whole query string.
    let decoded = percent_decode_str(raw).decode_utf8_lossy().to_string();

    // If it looks like JSON, try to extract {"query": "..."}.
    if decoded.trim_start().starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&decoded) {
            if let Some(q) = v.get("query").and_then(|q| q.as_str()) {
                return vec![q.to_string()];
            }
        }
    }

    // Fallback: treat the decoded string as the query document.
    vec![decoded]
}

/// Every parsable `variables` parameter in the URL.
fn extract_variables_from_get(req: &Request<Body>) -> Vec<serde_json::Value> {
    let Some(raw) = req.uri().query() else {
        return Vec::new();
    };

    // Standard GraphQL over GET: ?variables=<json>
    url::form_urlencoded::parse(raw.as_bytes())
        .filter(|(k, _)| k == "variables")
        .filter_map(|(_, v)| {
            // variables can be urlencoded JSON
            serde_json::from_str(&v).ok().or_else(|| {
                // Some clients double-encode; best-effort decode.
                serde_json::from_str(&percent_decode_str(&v).decode_utf8_lossy()).ok()
            })
        })
        .collect()
}

fn content_type(req: &Request<Body>) -> &str {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// The GraphQL operations in a JSON body: one for `{"query": ...}`, every element of a batch
/// (`[{"query": ...}, ...]`). `None` if the body is not JSON.
fn json_operations(
    req: &Request<Body>,
    inspected_body: &HttpBodyBytes,
) -> Option<Vec<serde_json::Value>> {
    let ct = content_type(req);
    if !(ct.starts_with("application/json") || ct.contains("+json")) {
        return None;
    }
    match serde_json::from_slice(inspected_body.as_ref()).ok()? {
        serde_json::Value::Array(batch) => Some(batch),
        single => Some(vec![single]),
    }
}

/// Every query document in the body.
fn extract_queries_from_body(req: &Request<Body>, inspected_body: &HttpBodyBytes) -> Vec<String> {
    if inspected_body.is_empty() {
        return Vec::new();
    }

    if let Some(operations) = json_operations(req, inspected_body) {
        return operations
            .iter()
            .filter_map(|op| op.get("query")?.as_str())
            .map(str::to_owned)
            .collect();
    }

    // `application/graphql` is the query document itself; treat anything else as one too.
    std::str::from_utf8(inspected_body.as_ref())
        .map(|s| vec![s.to_owned()])
        .unwrap_or_default()
}

pub fn looks_like_graphql_request(req: &Request<Body>, inspected_body: &HttpBodyBytes) -> bool {
    // Heuristic: if we can extract a "query" from GET or body, treat as GraphQL.
    !extract_queries_from_get(req).is_empty()
        || !extract_queries_from_body(req, inspected_body).is_empty()
}

/// True when the document is only the `__typename` meta-field (no args, no sub-selections).
///
/// GoTestWAF (and similar tooling) uses `GET ?query={__typename}` to detect a live GraphQL
/// endpoint. We still disable arbitrary GraphQL-over-GET by default (`allow_get: false`), but
/// allow this minimal probe so availability checks succeed through the WAF.
fn selection_set_is_only_typename_field(set: &SelectionSet<String>) -> bool {
    if set.items.len() != 1 {
        return false;
    }
    match &set.items[0] {
        Selection::Field(f) => {
            f.name == "__typename"
                && f.alias.is_none()
                && f.arguments.is_empty()
                && f.directives.is_empty()
                && f.selection_set.items.is_empty()
        }
        _ => false,
    }
}

fn is_typename_health_probe(query: &str) -> bool {
    let Ok(doc) = graphql_parser::parse_query::<String>(query) else {
        return false;
    };
    if doc.definitions.len() != 1 {
        return false;
    }
    match &doc.definitions[0] {
        Definition::Operation(op) => match op {
            OperationDefinition::SelectionSet(set) => selection_set_is_only_typename_field(set),
            OperationDefinition::Query(q) => {
                q.variable_definitions.is_empty()
                    && q.directives.is_empty()
                    && selection_set_is_only_typename_field(&q.selection_set)
            }
            OperationDefinition::Mutation(m) => {
                m.variable_definitions.is_empty()
                    && m.directives.is_empty()
                    && selection_set_is_only_typename_field(&m.selection_set)
            }
            OperationDefinition::Subscription(s) => {
                s.variable_definitions.is_empty()
                    && s.directives.is_empty()
                    && selection_set_is_only_typename_field(&s.selection_set)
            }
        },
        Definition::Fragment(_) => false,
    }
}

pub fn strip_graphql_field_suggestions(json_body: &[u8]) -> Option<Vec<u8>> {
    // Cheap pre-check before paying for a full JSON parse: the overwhelming majority of
    // responses are successful (no "errors" key at all), and a full `serde_json::from_slice`
    // into an owned `Value` tree is expensive for large bodies (e.g. list-shaped responses with
    // thousands of items). Skip straight past those without parsing anything.
    memmem::find(json_body, b"\"errors\"")?;

    // GraphQL errors are typically shaped like:
    // { "errors": [ { "message": "... Did you mean ...?" , ... } ], "data": ... }
    let mut v: serde_json::Value = serde_json::from_slice(json_body).ok()?;
    // A batched request is answered with an array of such objects.
    let responses = match &mut v {
        serde_json::Value::Array(batch) => batch.as_mut_slice(),
        single => std::slice::from_mut(single),
    };
    let errors = responses
        .iter_mut()
        .filter_map(|r| r.get_mut("errors")?.as_array_mut())
        .flatten();

    let mut changed = false;
    for err in errors {
        let Some(msg) = err.get_mut("message") else {
            continue;
        };
        let Some(s) = msg.as_str() else { continue };

        // Remove trailing suggestion clause. Common patterns:
        // - " ... Did you mean \"foo\"?"
        // - " ... Did you mean the field \"foo\"?"
        // - " ... Did you mean ... ?"
        let cut = s.find(" Did you mean").or_else(|| s.find("did you mean"));
        if let Some(idx) = cut {
            let trimmed = s[..idx].trim_end().to_string();
            *msg = serde_json::Value::String(trimmed);
            changed = true;
        }
    }

    if !changed {
        return None;
    }
    serde_json::to_vec(&v).ok()
}

/// Number of elements in a batched JSON request; `None` if the body is not a batch.
fn batch_len(req: &Request<Body>, inspected_body: &HttpBodyBytes) -> Option<usize> {
    let ct = content_type(req);
    if !(ct.starts_with("application/json") || ct.contains("+json")) {
        return None;
    }
    serde_json::from_slice::<Vec<serde::de::IgnoredAny>>(inspected_body.as_ref())
        .ok()
        .map(|batch| batch.len())
}

#[derive(Default)]
struct DocStats {
    aliases: usize,
    directives: usize,
}

type Fragments<'a> = HashMap<&'a str, &'a SelectionSet<'a, String>>;

fn operation_selection_set<'a>(
    op: &'a OperationDefinition<'a, String>,
) -> &'a SelectionSet<'a, String> {
    match op {
        OperationDefinition::Query(q) => &q.selection_set,
        OperationDefinition::Mutation(m) => &m.selection_set,
        OperationDefinition::Subscription(s) => &s.selection_set,
        OperationDefinition::SelectionSet(s) => s,
    }
}

fn collect_fragments<'a>(doc: &'a Document<'a, String>) -> Fragments<'a> {
    doc.definitions
        .iter()
        .filter_map(|def| match def {
            Definition::Fragment(f) => Some((f.name.as_str(), &f.selection_set)),
            Definition::Operation(_) => None,
        })
        .collect()
}

/// Fragment names ordered so that each comes after the fragments it spreads (except inside a
/// cycle, where one spread has to come first).
///
/// Measuring fragments once each in this order, and looking the results up at every spread, keeps
/// the work linear in the document size. Expanding spreads instead is exponential: a few hundred
/// bytes of `fragment A { ...B ...B } fragment B { ...C ...C } ...` can hold a CPU for minutes.
/// The traversal uses its own stack, so a long chain of fragments cannot overflow the thread's.
fn fragments_in_dependency_order<'a>(
    doc: &'a Document<'a, String>,
    fragments: &Fragments<'a>,
) -> Vec<&'a str> {
    fn spreads<'a>(set: &'a SelectionSet<'a, String>, out: &mut Vec<&'a str>) {
        for sel in &set.items {
            match sel {
                Selection::Field(f) => spreads(&f.selection_set, out),
                Selection::InlineFragment(f) => spreads(&f.selection_set, out),
                Selection::FragmentSpread(sp) => out.push(sp.fragment_name.as_str()),
            }
        }
    }

    let mut order = Vec::with_capacity(fragments.len());
    let mut seen = HashSet::new();
    // (fragment, its spreads that are still to be visited)
    let mut stack: Vec<(&str, Vec<&str>)> = Vec::new();
    let visit = |name: &'a str, seen: &mut HashSet<&'a str>| {
        let set = fragments.get(name)?;
        seen.insert(name).then(|| {
            let mut pending = Vec::new();
            spreads(set, &mut pending);
            (name, pending)
        })
    };

    for def in &doc.definitions {
        let Definition::Fragment(f) = def else {
            continue;
        };
        stack.extend(visit(f.name.as_str(), &mut seen));
        while let Some((name, pending)) = stack.last_mut() {
            if let Some(next) = pending.pop() {
                stack.extend(visit(next, &mut seen));
            } else {
                order.push(*name);
                stack.pop();
            }
        }
    }
    order
}

/// Nesting depth with fragment spreads counted as if they were written out. A spread of an
/// undefined fragment, or one that closes a cycle, counts as 1.
fn max_depth_document<'a>(doc: &'a Document<'a, String>) -> usize {
    fn set_depth(set: &SelectionSet<String>, known: &HashMap<&str, usize>) -> usize {
        set.items
            .iter()
            .map(|sel| {
                1 + match sel {
                    Selection::Field(f) => set_depth(&f.selection_set, known),
                    Selection::InlineFragment(f) => set_depth(&f.selection_set, known),
                    Selection::FragmentSpread(sp) => {
                        known.get(sp.fragment_name.as_str()).copied().unwrap_or(0)
                    }
                }
            })
            .max()
            .unwrap_or(0)
    }

    let fragments = collect_fragments(doc);
    let mut known = HashMap::new();
    for name in fragments_in_dependency_order(doc, &fragments) {
        let depth = set_depth(fragments[name], &known);
        known.insert(name, depth);
    }

    doc.definitions
        .iter()
        .filter_map(|def| match def {
            Definition::Operation(op) => Some(set_depth(operation_selection_set(op), &known)),
            Definition::Fragment(_) => None,
        })
        .max()
        .unwrap_or(0)
}

fn count_aliases_and_directives(doc: &Document<String>) -> DocStats {
    fn walk_set(set: &SelectionSet<String>, out: &mut DocStats) {
        for sel in &set.items {
            match sel {
                Selection::Field(f) => {
                    if f.alias.is_some() {
                        out.aliases += 1;
                    }
                    out.directives += f.directives.len();
                    walk_set(&f.selection_set, out);
                }
                Selection::InlineFragment(f) => {
                    out.directives += f.directives.len();
                    walk_set(&f.selection_set, out);
                }
                Selection::FragmentSpread(f) => {
                    out.directives += f.directives.len();
                }
            }
        }
    }

    let mut out = DocStats::default();
    for def in &doc.definitions {
        match def {
            Definition::Operation(op) => {
                // graphql-parser represents operations with an internal enum; selection_set is accessible via match.
                let set = match op {
                    graphql_parser::query::OperationDefinition::Query(q) => &q.selection_set,
                    graphql_parser::query::OperationDefinition::Mutation(m) => &m.selection_set,
                    graphql_parser::query::OperationDefinition::Subscription(s) => &s.selection_set,
                    graphql_parser::query::OperationDefinition::SelectionSet(s) => s,
                };
                walk_set(set, &mut out);
            }
            Definition::Fragment(f) => {
                out.directives += f.directives.len();
                walk_set(&f.selection_set, &mut out);
            }
        }
    }
    out
}

fn compute_cost<'a>(doc: &'a Document<'a, String>, cfg: &GraphqlSecurityConfig) -> f64 {
    // Configurable, schema-agnostic complexity model inspired by graphql-armor's cost-limit plugin:
    // - Scalars cost `scalar_cost`
    // - Objects (fields with sub-selection) cost `object_cost`
    // - Each nesting level multiplies child cost by `depth_cost_factor` (unless flatten_fragments=true)
    // - Fragment spreads cost what the fragment costs. One that closes a cycle costs
    //   `fragment_recursion_cost`.

    fn is_introspection_field(name: &str) -> bool {
        name == "__schema" || name == "__type"
    }

    fn walk_selection_set(
        set: &SelectionSet<String>,
        cfg: &GraphqlSecurityConfig,
        fragments: &Fragments,
        known: &HashMap<&str, f64>,
    ) -> f64 {
        let mut total = 0.0f64;
        for sel in &set.items {
            total += walk_selection(sel, cfg, fragments, known);
        }
        total
    }

    fn walk_selection(
        sel: &Selection<String>,
        cfg: &GraphqlSecurityConfig,
        fragments: &Fragments,
        known: &HashMap<&str, f64>,
    ) -> f64 {
        match sel {
            Selection::Field(f) => {
                if cfg.cost_ignore_introspection && is_introspection_field(f.name.as_str()) {
                    return 0.0;
                }

                let has_children = !f.selection_set.items.is_empty();
                let mut cost = if has_children {
                    cfg.cost_object_cost as f64
                } else {
                    cfg.cost_scalar_cost as f64
                };

                if has_children {
                    for child in &f.selection_set.items {
                        let child_cost = walk_selection(child, cfg, fragments, known);
                        if cfg.cost_flatten_fragments {
                            cost += child_cost;
                        } else {
                            cost += cfg.cost_depth_cost_factor * child_cost;
                        }
                    }
                }

                // List-size multiplier: a `first`/`last` pagination argument tells us how many
                // times this field's (and its children's) cost is expected to fan out --
                // without this, `posts(first: 999999) { ... }` costs the same as
                // `posts(first: 1) { ... }`, letting an attacker bypass max_cost entirely by
                // requesting a huge page size. Mirrors graphql-armor's cost-limit plugin: only
                // the first matching `first`/`last` argument counts, and it must be a literal
                // integer (a variable-backed page size can't be sized statically here).
                for (name, value) in &f.arguments {
                    if name == "first" || name == "last" {
                        if let graphql_parser::query::Value::Int(n) = value {
                            if let Some(n) = n.as_i64() {
                                let multiplier = (n as f64).max(1.0);
                                cost *= multiplier;
                            }
                        }
                        break;
                    }
                }

                cost
            }
            Selection::InlineFragment(f) => {
                // Inline fragments do not add base cost in this model; only their contents.
                walk_selection_set(&f.selection_set, cfg, fragments, known)
            }
            Selection::FragmentSpread(sp) => {
                let name = sp.fragment_name.as_str();
                match known.get(name) {
                    Some(cost) => *cost,
                    None if fragments.contains_key(name) => cfg.cost_fragment_recursion_cost as f64,
                    None => 0.0, // undefined fragment
                }
            }
        }
    }

    let fragments = collect_fragments(doc);
    let mut known = HashMap::new();
    for name in fragments_in_dependency_order(doc, &fragments) {
        let cost = walk_selection_set(fragments[name], cfg, &fragments, &known);
        known.insert(name, cost);
    }

    let mut total = 0.0f64;
    for def in &doc.definitions {
        if let Definition::Operation(op) = def {
            total += walk_selection_set(operation_selection_set(op), cfg, &fragments, &known);
        }
    }
    total
}

/// The `variables` of every operation in a JSON body.
fn extract_variables_from_body(
    req: &Request<Body>,
    inspected_body: &HttpBodyBytes,
) -> Vec<serde_json::Value> {
    json_operations(req, inspected_body)
        .unwrap_or_default()
        .iter()
        .filter_map(|op| op.get("variables").cloned())
        .collect()
}

#[derive(Default)]
struct VariablesStats {
    depth: usize,
    keys: usize,
    max_array_len: usize,
    approx_bytes: usize,
}

fn variables_stats(v: &serde_json::Value) -> VariablesStats {
    fn walk(v: &serde_json::Value, depth: usize, out: &mut VariablesStats) {
        out.depth = out.depth.max(depth);
        match v {
            serde_json::Value::Object(map) => {
                out.keys += map.len();
                for (_, vv) in map {
                    walk(vv, depth + 1, out);
                }
            }
            serde_json::Value::Array(arr) => {
                out.max_array_len = out.max_array_len.max(arr.len());
                for vv in arr {
                    walk(vv, depth + 1, out);
                }
            }
            _ => {}
        }
    }

    let mut out = VariablesStats::default();
    walk(v, 1, &mut out);
    // Approximate bytes by serializing just the variables value.
    out.approx_bytes = serde_json::to_vec(v).map(|b| b.len()).unwrap_or(0);
    out
}

/// Counts GraphQL lexer tokens in a query document, following the GraphQL spec's lexical
/// grammar closely enough for a security limit: ignored tokens (whitespace, commas, the UTF-8
/// BOM, `#` comments) are skipped, and each Name / Int / Float / String / BlockString /
/// Punctuator is counted once -- mirroring how graphql-armor's `max-tokens` plugin counts
/// `Lexer.advance()` calls. This intentionally works on the raw string rather than the parsed
/// AST, so it still bounds parser work even on documents crafted to be expensive (or to hang)
/// during parsing.
fn count_graphql_tokens(query: &str) -> usize {
    let bytes = query.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut count = 0usize;

    fn is_name_start(b: u8) -> bool {
        b == b'_' || b.is_ascii_alphabetic()
    }
    fn is_name_continue(b: u8) -> bool {
        b == b'_' || b.is_ascii_alphanumeric()
    }

    while i < len {
        let b = bytes[i];

        // Ignored tokens: whitespace, commas, UTF-8 BOM.
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' || b == b',' {
            i += 1;
            continue;
        }
        if b == 0xEF && bytes.get(i + 1) == Some(&0xBB) && bytes.get(i + 2) == Some(&0xBF) {
            i += 3;
            continue;
        }

        // Comments: '#' to end of line.
        if b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }

        // Block string: """...""" (one token, regardless of contents).
        if b == b'"' && bytes.get(i + 1) == Some(&b'"') && bytes.get(i + 2) == Some(&b'"') {
            count += 1;
            i += 3;
            while i < len {
                if bytes[i] == b'\\'
                    && bytes.get(i + 1) == Some(&b'"')
                    && bytes.get(i + 2) == Some(&b'"')
                    && bytes.get(i + 3) == Some(&b'"')
                {
                    // Escaped triple-quote does not terminate the block string.
                    i += 4;
                    continue;
                }
                if bytes[i] == b'"' && bytes.get(i + 1) == Some(&b'"') && bytes.get(i + 2) == Some(&b'"') {
                    i += 3;
                    break;
                }
                i += 1;
            }
            continue;
        }

        // String value: "..." (one token, regardless of contents).
        if b == b'"' {
            count += 1;
            i += 1;
            while i < len && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < len {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if i < len {
                i += 1; // closing quote
            }
            continue;
        }

        // Name: /[_A-Za-z][_0-9A-Za-z]*/
        if is_name_start(b) {
            count += 1;
            i += 1;
            while i < len && is_name_continue(bytes[i]) {
                i += 1;
            }
            continue;
        }

        // Int/Float value.
        if b.is_ascii_digit() || (b == b'-' && bytes.get(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            count += 1;
            i += 1;
            while i < len
                && matches!(bytes[i], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
            {
                i += 1;
            }
            continue;
        }

        // Spread punctuator: "..."
        if b == b'.' && bytes.get(i + 1) == Some(&b'.') && bytes.get(i + 2) == Some(&b'.') {
            count += 1;
            i += 3;
            continue;
        }

        // Single-byte punctuators: ! $ & ( ) : = @ [ ] { | }
        if matches!(
            b,
            b'!' | b'$' | b'&' | b'(' | b')' | b':' | b'=' | b'@' | b'[' | b']' | b'{' | b'|' | b'}'
        ) {
            count += 1;
            i += 1;
            continue;
        }

        // Unrecognized byte (stray punctuation, multi-byte UTF-8 continuation bytes outside a
        // string, etc.) -- skip without counting. The parser itself will reject genuinely
        // invalid syntax; this is a coarse security limit, not a spec-perfect lexer.
        i += 1;
    }

    count
}

pub fn evaluate_graphql_security(
    cfg: &GraphqlSecurityConfig,
    req: &Request<Body>,
    inspected_body: &HttpBodyBytes,
) -> Result<GraphqlMatch> {
    if !cfg.enabled {
        return Ok(GraphqlMatch::no_match());
    }

    if cfg.block_graphiql && req.uri().path().eq_ignore_ascii_case("/graphiql") {
        return Ok(GraphqlMatch::matched("graphql_graphiql_blocked"));
    }

    let url_queries = extract_queries_from_get(req);
    let body_queries = extract_queries_from_body(req, inspected_body);

    // Introspection: check before the GraphQL-over-GET gate so GET introspection is reported as
    // `graphql_introspection_blocked` (not masked by `graphql_get_disabled`).
    let allow_introspection = cfg
        .allow_introspection_header
        .as_deref()
        .and_then(|h| header::HeaderName::from_bytes(h.as_bytes()).ok())
        .is_some_and(|h| req.headers().contains_key(h));

    if cfg.block_introspection && !allow_introspection {
        if let Some(qs) = req.uri().query() {
            if contains_introspection_bytes(qs.as_bytes()) {
                return Ok(GraphqlMatch::matched("graphql_introspection_blocked"));
            }
        }

        // Decoded queries too: JSON can spell `__schema` as `\u005f_schema`.
        if url_queries
            .iter()
            .chain(&body_queries)
            .any(|q| contains_introspection_bytes(q.as_bytes()))
        {
            return Ok(GraphqlMatch::matched("graphql_introspection_blocked"));
        }
        if contains_introspection_bytes(inspected_body.as_ref()) {
            return Ok(GraphqlMatch::matched("graphql_introspection_blocked"));
        }
    }

    // If this looks like a GraphQL GET request, optionally block it.
    if req.method() == http::Method::GET && !cfg.allow_get {
        // Only block GET when it plausibly carries a GraphQL operation.
        // (Avoid breaking random GET traffic that just happens to pass through the proxy.)
        if url_queries.iter().any(|q| !is_typename_health_probe(q)) {
            return Ok(GraphqlMatch::matched("graphql_get_disabled"));
        }
    }

    // Variables limits: inspect variables from GET (?variables=) or JSON body {"variables": ...}
    // Apply before parsing the query document so a huge variables blob can't bypass cheap checks.
    // Which source the upstream reads is unknown, so all of them must be within the limits.
    let variables = extract_variables_from_get(req)
        .into_iter()
        .chain(extract_variables_from_body(req, inspected_body));
    for vars in variables {
        let st = variables_stats(&vars);

        if let Some(max_b) = cfg.max_variables_bytes {
            if st.approx_bytes > max_b {
                return Ok(GraphqlMatch::matched("graphql_variables_too_large"));
            }
        }
        if let Some(max_d) = cfg.max_variables_depth {
            if st.depth > max_d {
                return Ok(GraphqlMatch::matched("graphql_variables_depth_exceeded"));
            }
        }
        if let Some(max_k) = cfg.max_variables_keys {
            if st.keys > max_k {
                return Ok(GraphqlMatch::matched("graphql_variables_keys_exceeded"));
            }
        }
        if let Some(max_a) = cfg.max_variables_array_len {
            if st.max_array_len > max_a {
                return Ok(GraphqlMatch::matched("graphql_variables_array_exceeded"));
            }
        }
    }

    if cfg.block_batch || cfg.max_batch_operations.is_some() {
        if let Some(len) = batch_len(req, inspected_body) {
            if cfg.block_batch {
                return Ok(GraphqlMatch::matched("graphql_batch_blocked"));
            }
            if cfg.max_batch_operations.is_some_and(|max| len > max) {
                return Ok(GraphqlMatch::matched("graphql_batch_too_large"));
            }
        }
    }

    // Check the URL and the body: a harmless `?query={__typename}` must not hide the body that the
    // upstream may execute instead.
    for query in url_queries.into_iter().chain(body_queries) {
        let m = evaluate_query(cfg, &query);
        if m.matched {
            return Ok(m);
        }
    }
    Ok(GraphqlMatch::no_match())
}

/// Applies the structural limits to one query document.
fn evaluate_query(cfg: &GraphqlSecurityConfig, query: &str) -> GraphqlMatch {
    if let Some(max_bytes) = cfg.max_query_bytes {
        if query.len() > max_bytes {
            return GraphqlMatch::matched("graphql_query_too_large");
        }
    }

    // Token count is checked on the raw string (not the parsed AST) so it still bounds parser
    // work even on documents crafted to be expensive -- or to hang -- during parsing.
    if let Some(max_tokens) = cfg.max_tokens {
        if count_graphql_tokens(query) > max_tokens {
            return GraphqlMatch::matched("graphql_max_tokens_exceeded");
        }
    }

    // Parse and compute stats for depth/aliases/directives.
    let doc = match graphql_parser::parse_query::<String>(query) {
        Ok(d) => d,
        Err(_) => {
            if cfg.block_invalid_query {
                return GraphqlMatch::matched("graphql_invalid_query");
            }
            return GraphqlMatch::no_match();
        }
    };

    if let Some(max_depth) = cfg.max_depth {
        let depth = max_depth_document(&doc);
        if depth > max_depth {
            return GraphqlMatch::matched("graphql_depth_exceeded");
        }
    }

    let stats = count_aliases_and_directives(&doc);

    if let Some(max_aliases) = cfg.max_aliases {
        if stats.aliases > max_aliases {
            return GraphqlMatch::matched("graphql_aliases_exceeded");
        }
    }

    if let Some(max_directives) = cfg.max_directives {
        if stats.directives > max_directives {
            return GraphqlMatch::matched("graphql_directives_exceeded");
        }
    }

    if let Some(max_cost) = cfg.max_cost {
        let cost = compute_cost(&doc, cfg);
        if cost > max_cost as f64 {
            return GraphqlMatch::matched("graphql_cost_exceeded");
        }
    }

    GraphqlMatch::no_match()
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    fn cfg_base() -> GraphqlSecurityConfig {
        GraphqlSecurityConfig {
            enabled: true,
            block_non_graphql_paths: false,
            block_introspection: false,
            allow_introspection_header: None,
            allow_get: false,
            block_graphiql: false,
            max_query_bytes: None,
            max_tokens: None,
            max_depth: None,
            max_aliases: None,
            max_directives: None,
            max_cost: None,
            cost_scalar_cost: 1,
            cost_object_cost: 2,
            cost_depth_cost_factor: 1.5,
            cost_flatten_fragments: false,
            cost_ignore_introspection: true,
            cost_fragment_recursion_cost: 1000,
            max_variables_bytes: None,
            max_variables_depth: None,
            max_variables_keys: None,
            max_variables_array_len: None,
            block_batch: false,
            max_batch_operations: None,
            block_invalid_query: false,
            block_field_suggestions: true,
            max_response_bytes: 256 * 1024,
        }
    }

    fn req(method: Method, uri: &str, content_type: Option<&str>) -> Request<Body> {
        let mut b = Request::builder().method(method).uri(uri);
        if let Some(ct) = content_type {
            b = b.header(header::CONTENT_TYPE, ct);
        }
        b.body(Body::empty()).unwrap()
    }

    fn bytes(s: &str) -> HttpBodyBytes {
        HttpBodyBytes::from(s.to_owned())
    }

    #[test]
    fn disabled_does_not_match() {
        let cfg = GraphqlSecurityConfig {
            enabled: false,
            block_introspection: true,
            ..cfg_base()
        };
        let r = req(
            Method::GET,
            "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
            None,
        );
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(!m.matched);
        assert!(m.reason.is_none());
    }

    #[test]
    fn blocks_introspection_from_get_query_param() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            ..cfg_base()
        };
        let r = req(
            Method::GET,
            "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
            None,
        );
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_introspection_blocked"));
    }

    #[test]
    fn blocks_introspection_from_json_body_query_field() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let body = bytes(r#"{"query":"query { __schema { queryType { name } } }"}"#);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_introspection_blocked"));
    }

    #[test]
    fn blocks_introspection_from_application_graphql_body() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { __type(name: \"Query\") { name } }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_introspection_blocked"));
    }

    #[test]
    fn blocks_batched_json_when_enabled() {
        let cfg = GraphqlSecurityConfig {
            block_batch: true,
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let body = bytes(r#"[{"query":"query { ping }"},{"query":"query { ping }"}]"#);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_batch_blocked"));
    }

    #[test]
    fn enforces_max_query_bytes() {
        let cfg = GraphqlSecurityConfig {
            max_query_bytes: Some(10),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { ping }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_query_too_large"));
    }

    #[test]
    fn enforces_max_depth() {
        let cfg = GraphqlSecurityConfig {
            max_depth: Some(3),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { a { b { c { d } } } }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_depth_exceeded"));
    }

    #[test]
    fn enforces_max_depth_with_fragments_flattened() {
        let cfg = GraphqlSecurityConfig {
            max_depth: Some(3),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        // Without fragment expansion, this used to undercount depth.
        let body = bytes(
            r#"
            query {
              a { ...Frag }
            }
            fragment Frag on Query {
              b { c { d } }
            }
        "#,
        );
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_depth_exceeded"));
    }

    #[test]
    fn enforces_max_aliases() {
        let cfg = GraphqlSecurityConfig {
            max_aliases: Some(1),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { a1: ping a2: ping }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_aliases_exceeded"));
    }

    #[test]
    fn enforces_max_directives() {
        let cfg = GraphqlSecurityConfig {
            max_directives: Some(1),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { ping @skip(if: true) @include(if: true) }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_directives_exceeded"));
    }

    #[test]
    fn invalid_query_does_not_match_limits() {
        let cfg = GraphqlSecurityConfig {
            max_depth: Some(1),
            max_aliases: Some(0),
            max_directives: Some(0),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("not actually graphql");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn enforces_max_cost_with_fragments() {
        let cfg = GraphqlSecurityConfig {
            max_cost: Some(3),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        // With default cost model (scalar=1, object=2, depth_factor=1.5), this is well above 3.
        let body = bytes(
            r#"
            query {
              a { ...Frag }
            }
            fragment Frag on Query {
              b { c { d } }
            }
        "#,
        );
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_cost_exceeded"));
    }

    #[test]
    fn cost_limit_can_ignore_introspection_fields() {
        let cfg = GraphqlSecurityConfig {
            max_cost: Some(1),
            block_introspection: false,
            cost_ignore_introspection: true,
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { __schema { types { name } } }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn allows_introspection_when_allow_header_present() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            allow_introspection_header: Some("x-gotestwaf-test".to_string()),
            ..cfg_base()
        };
        let mut r = req(Method::POST, "/graphql", Some("application/json"));
        r.headers_mut()
            .insert("x-gotestwaf-test", header::HeaderValue::from_static("1"));
        let body = bytes(r#"{"query":"query { __schema { queryType { name } } }"}"#);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn does_not_block_typename_meta_field() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            ..cfg_base()
        };
        let r = req(Method::GET, "/graphql?query=%7B__typename%7D", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn blocks_introspection_when_querystring_is_json_blob() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            ..cfg_base()
        };
        // GoTestWAF can send URL-encoded JSON in the query string (without query=).
        let r = req(
            Method::GET,
            "/graphql?%7B%22query%22:%22query%20%7B__schema%7BqueryType%7Bname%7D%7D%7D%22%7D",
            None,
        );
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_introspection_blocked"));
    }

    #[test]
    fn blocks_graphql_get_when_disabled() {
        let cfg = GraphqlSecurityConfig {
            allow_get: false,
            ..cfg_base()
        };
        let r = req(Method::GET, "/graphql?query=%7Bping%7D", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_get_disabled"));
    }

    #[test]
    fn allows_gtw_typename_get_probe_when_get_disabled() {
        let cfg = GraphqlSecurityConfig {
            allow_get: false,
            ..cfg_base()
        };
        // GoTestWAF GraphQL availability check: GET with ?query={__typename}
        let r = req(Method::GET, "/graphql?query=%7B__typename%7D", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn allows_graphql_get_when_enabled() {
        let cfg = GraphqlSecurityConfig {
            allow_get: true,
            ..cfg_base()
        };
        let r = req(Method::GET, "/graphql?query=%7Bping%7D", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn strips_field_suggestions_from_graphql_errors() {
        let body = br#"{"errors":[{"message":"Cannot query field \"foo\" on type \"Query\". Did you mean \"bar\"?"}],"data":null}"#;
        let out = strip_graphql_field_suggestions(body).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let msg = v["errors"][0]["message"].as_str().unwrap();
        assert_eq!(msg, "Cannot query field \"foo\" on type \"Query\".");
    }

    #[test]
    fn returns_none_for_success_response_with_no_errors_key() {
        // A success-shaped body with no "errors" key anywhere (e.g. a bigList-style response
        // with thousands of items) has nothing to strip. This is also the case the cheap
        // `memmem` pre-check is meant to short-circuit before paying for a full JSON parse --
        // see the perf investigation in the accompanying plan for the measured before/after.
        let body = br#"{"data":{"bigList":[{"id":1,"name":"item-1"},{"id":2,"name":"item-2"}]}}"#;
        assert_eq!(strip_graphql_field_suggestions(body), None);
    }

    #[test]
    fn returns_none_for_malformed_body_without_errors_substring() {
        // Malformed JSON that doesn't even contain the "errors" substring must not panic or
        // attempt a parse -- the pre-check should reject it immediately, same as a well-formed
        // body would if it lacked an "errors" key.
        let body = b"not json at all, and definitely no e-r-r-o-r-s substring here";
        assert_eq!(strip_graphql_field_suggestions(body), None);
    }

    #[test]
    fn blocks_invalid_graphql_when_enabled() {
        let cfg = GraphqlSecurityConfig {
            block_invalid_query: true,
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("not actually graphql");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_invalid_query"));
    }

    #[test]
    fn enforces_max_variables_bytes() {
        let cfg = GraphqlSecurityConfig {
            max_variables_bytes: Some(10),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let body = bytes(r#"{"query":"query { ping }","variables":{"a":"0123456789"}} "#);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_variables_too_large"));
    }

    #[test]
    fn enforces_max_variables_depth() {
        let cfg = GraphqlSecurityConfig {
            max_variables_depth: Some(3),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let body = bytes(r#"{"query":"query { ping }","variables":{"a":{"b":{"c":{"d":1}}}}}"#);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_variables_depth_exceeded"));
    }

    #[test]
    fn enforces_max_variables_keys() {
        let cfg = GraphqlSecurityConfig {
            max_variables_keys: Some(2),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let body = bytes(r#"{"query":"query { ping }","variables":{"a":1,"b":2,"c":3}}"#);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_variables_keys_exceeded"));
    }

    #[test]
    fn enforces_max_variables_array_len() {
        let cfg = GraphqlSecurityConfig {
            max_variables_array_len: Some(2),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let body = bytes(r#"{"query":"query { ping }","variables":{"a":[1,2,3]}}"#);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_variables_array_exceeded"));
    }

    #[test]
    fn introspection_token_boundary_ignores_trailing_identifier_suffix() {
        // A field/identifier that merely *ends* with "__type"/"__schema" (e.g. a custom
        // field name) must not be flagged -- only the real `__type`/`__schema` fields.
        assert!(!contains_introspection_bytes(b"{ custom__type(id: 1) }"));
        assert!(!contains_introspection_bytes(b"{ foo__schema: bar }"));
        assert!(!contains_introspection_bytes(b"my__typeSomething"));
    }

    #[test]
    fn introspection_token_boundary_still_matches_real_fields() {
        assert!(contains_introspection_bytes(b"{__schema{queryType{name}}}"));
        assert!(contains_introspection_bytes(
            b"query { __type(name: \"Query\") { name } }"
        ));
        assert!(contains_introspection_bytes(b" __type "));
    }

    #[test]
    fn introspection_token_boundary_still_excludes_typename() {
        assert!(!contains_introspection_bytes(b"{ __typename }"));
    }

    // -- count_graphql_tokens ------------------------------------------------------------

    #[test]
    fn token_count_ignores_whitespace_and_commas() {
        assert_eq!(count_graphql_tokens("{a,b,c}"), 5); // { a b c }
        assert_eq!(count_graphql_tokens("{ a ,  b\n\t, c }"), 5);
    }

    #[test]
    fn token_count_ignores_comments() {
        // The comment (including the "__schema" text inside it) contributes no tokens.
        assert_eq!(count_graphql_tokens("{ a # comment __schema\n b }"), 4); // { a b }
    }

    #[test]
    fn token_count_counts_string_and_block_string_values_as_one_token() {
        assert_eq!(count_graphql_tokens(r#"{ a(x: "hello world") }"#), 8); // { a ( x : STR ) }
        assert_eq!(
            count_graphql_tokens("{ a(x: \"\"\"hello\nworld\"\"\") }"),
            8
        );
    }

    #[test]
    fn token_count_counts_spread_as_single_punctuator() {
        // { ...Frag } => { , ... , Frag , }
        assert_eq!(count_graphql_tokens("{ ...Frag }"), 4);
    }

    #[test]
    fn token_count_matches_simple_query() {
        assert_eq!(count_graphql_tokens("query { ping }"), 4);
    }

    // -- max_tokens ------------------------------------------------------------------------

    #[test]
    fn enforces_max_tokens() {
        let cfg = GraphqlSecurityConfig {
            max_tokens: Some(3),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        // "query { ping }" is 4 tokens: query { ping }
        let body = bytes("query { ping }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_max_tokens_exceeded"));
    }

    #[test]
    fn allows_query_within_max_tokens_budget() {
        let cfg = GraphqlSecurityConfig {
            max_tokens: Some(10),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { ping }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn max_tokens_can_flag_compact_queries_that_pass_byte_limit() {
        // A query with many short aliases can stay well under a byte budget while still
        // containing a large number of tokens -- this is exactly the gap max_tokens closes
        // that max_query_bytes alone cannot.
        let cfg = GraphqlSecurityConfig {
            max_query_bytes: Some(1000),
            max_tokens: Some(20),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let mut q = String::from("{");
        for i in 0..100 {
            q.push_str(&format!("a{i}:x "));
        }
        q.push('}');
        assert!(q.len() < 1000);
        let body = bytes(&q);
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_max_tokens_exceeded"));
    }

    // -- cost-limit first/last pagination multiplier ----------------------------------------

    #[test]
    fn cost_limit_multiplies_by_first_argument() {
        // Without accounting for `first`, `items(first: 1000) { name }` costs the same as
        // `items(first: 1) { name }` (object_cost=2 + depth_factor=1.5 * scalar_cost=1 = 3.5),
        // letting an attacker bypass max_cost by requesting a huge page size. With the
        // multiplier applied this must exceed a modest max_cost.
        let cfg = GraphqlSecurityConfig {
            max_cost: Some(50),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { items(first: 1000) { name } }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_cost_exceeded"));
    }

    #[test]
    fn cost_limit_without_first_argument_stays_low() {
        // Control case: the same shape query without a `first` argument stays well under the
        // same max_cost, confirming the multiplier (not some other change) drives the block.
        let cfg = GraphqlSecurityConfig {
            max_cost: Some(50),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query { items { name } }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn cost_limit_first_argument_as_variable_does_not_crash_or_multiply() {
        // A variable-backed page size (`first: $n`) can't be sized statically at this layer;
        // it must not panic and must not be treated as a multiplier.
        let cfg = GraphqlSecurityConfig {
            max_cost: Some(50),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        let body = bytes("query($n: Int) { items(first: $n) { name } }");
        let m = evaluate_graphql_security(&cfg, &r, &body).unwrap();
        assert!(!m.matched);
    }

    // -- block_graphiql ----------------------------------------------------------------------

    #[test]
    fn block_graphiql_blocks_when_enabled() {
        let cfg = GraphqlSecurityConfig {
            block_graphiql: true,
            ..cfg_base()
        };
        let r = req(Method::GET, "/graphiql", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_graphiql_blocked"));
    }

    #[test]
    fn block_graphiql_is_case_insensitive() {
        let cfg = GraphqlSecurityConfig {
            block_graphiql: true,
            ..cfg_base()
        };
        let r = req(Method::GET, "/GraphiQL", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_graphiql_blocked"));
    }

    #[test]
    fn block_graphiql_allows_when_disabled_by_default() {
        let cfg = cfg_base(); // block_graphiql: false
        let r = req(Method::GET, "/graphiql", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        assert!(!m.matched);
    }

    #[test]
    fn block_graphiql_does_not_affect_other_paths() {
        let cfg = GraphqlSecurityConfig {
            block_graphiql: true,
            ..cfg_base()
        };
        let r = req(Method::GET, "/graphql?query=%7Bping%7D", None);
        let m = evaluate_graphql_security(&cfg, &r, &HttpBodyBytes::new()).unwrap();
        // allow_get defaults to false in cfg_base, so this is blocked for a different reason
        // (GET disabled), not graphiql -- confirms the graphiql check is path-scoped.
        assert!(m.matched);
        assert_eq!(m.reason, Some("graphql_get_disabled"));
    }

    fn reason(cfg: &GraphqlSecurityConfig, r: &Request<Body>, body: &str) -> Option<&'static str> {
        let m = evaluate_graphql_security(cfg, r, &bytes(body)).unwrap();
        assert_eq!(m.matched, m.reason.is_some());
        m.reason
    }

    fn graphql_post(cfg: &GraphqlSecurityConfig, query: &str) -> Option<&'static str> {
        let r = req(Method::POST, "/graphql", Some("application/graphql"));
        reason(cfg, &r, query)
    }

    fn cost(query: &str, cfg: &GraphqlSecurityConfig) -> f64 {
        compute_cost(&graphql_parser::parse_query::<String>(query).unwrap(), cfg)
    }

    fn depth(query: &str) -> usize {
        max_depth_document(&graphql_parser::parse_query::<String>(query).unwrap())
    }

    #[test]
    fn get_query_comes_from_the_parameter_a_json_blob_or_the_raw_string() {
        let get = |uri: &str| {
            extract_queries_from_get(&req(Method::GET, uri, None))
                .into_iter()
                .next()
        };
        assert_eq!(get("/graphql"), None);
        assert_eq!(get("/graphql?a=1&query=%7Bping%7D").unwrap(), "{ping}");
        assert_eq!(
            get("/graphql?%7B%22query%22%3A%22%7Bping%7D%22%7D").unwrap(),
            "{ping}"
        );
        // JSON without a string `query`, or something that only looks like JSON.
        assert_eq!(
            get("/graphql?%7B%22query%22%3A1%7D").unwrap(),
            "{\"query\":1}"
        );
        assert_eq!(get("/graphql?%7Bping%7D").unwrap(), "{ping}");
        assert_eq!(get("/graphql?ping").unwrap(), "ping");
    }

    #[test]
    fn get_variables_accept_plain_and_double_encoded_json() {
        let get = |uri: &str| {
            extract_variables_from_get(&req(Method::GET, uri, None))
                .into_iter()
                .next()
        };
        let one = serde_json::json!({"a": 1});
        assert_eq!(
            get("/graphql?variables=%7B%22a%22%3A1%7D"),
            Some(one.clone())
        );
        assert_eq!(
            get("/graphql?query=x&variables=%257B%2522a%2522%253A1%257D"),
            Some(one)
        );
        assert_eq!(get("/graphql?variables="), None);
        assert_eq!(get("/graphql?variables=nope"), None);
        assert_eq!(get("/graphql?query=x"), None);
        assert_eq!(get("/graphql"), None);
    }

    #[test]
    fn enforces_variable_limits_on_get() {
        let cfg = GraphqlSecurityConfig {
            allow_get: true,
            max_variables_keys: Some(1),
            max_variables_array_len: Some(2),
            max_variables_depth: Some(3),
            max_variables_bytes: Some(100),
            ..cfg_base()
        };
        let with = |vars: &str| {
            let uri = format!(
                "/graphql?query=%7Bping%7D&variables={}",
                percent_encoding::utf8_percent_encode(vars, percent_encoding::NON_ALPHANUMERIC)
            );
            reason(&cfg, &req(Method::GET, &uri, None), "")
        };
        assert_eq!(with(r#"{"a":[1,2]}"#), None);
        assert_eq!(
            with(r#"{"a":1,"b":2}"#),
            Some("graphql_variables_keys_exceeded")
        );
        assert_eq!(with("[1,2,3]"), Some("graphql_variables_array_exceeded"));
        assert_eq!(with("[[[1]]]"), Some("graphql_variables_depth_exceeded"));
        assert_eq!(
            with(&format!("\"{}\"", "x".repeat(200))),
            Some("graphql_variables_too_large")
        );
    }

    #[test]
    fn body_query_depends_on_the_content_type() {
        let body = |ct: Option<&str>, b: &[u8]| {
            extract_queries_from_body(
                &req(Method::POST, "/graphql", ct),
                &HttpBodyBytes::copy_from_slice(b),
            )
            .into_iter()
            .next()
        };
        assert_eq!(body(None, b""), None);
        assert_eq!(
            body(Some("application/graphql"), b"{ping}").unwrap(),
            "{ping}"
        );
        assert_eq!(body(Some("application/graphql"), b"\xff"), None);
        assert_eq!(
            body(Some("application/vnd.api+json"), br#"{"query":"{ping}"}"#).unwrap(),
            "{ping}"
        );
        assert_eq!(body(Some("application/json"), b"[]"), None);
        assert_eq!(body(Some("application/json"), b"{}"), None);
        assert_eq!(body(Some("application/json"), b"{oops").unwrap(), "{oops");
        assert_eq!(body(Some("text/plain"), b"{ping}").unwrap(), "{ping}");
        assert_eq!(body(Some("text/plain"), b"\xff"), None);
    }

    #[test]
    fn body_variables_need_a_json_object() {
        let vars = |ct: Option<&str>, b: &str| {
            extract_variables_from_body(&req(Method::POST, "/graphql", ct), &bytes(b))
                .into_iter()
                .next()
        };
        let json = Some("application/json");
        assert_eq!(vars(json, r#"{"variables":1}"#), Some(serde_json::json!(1)));
        assert_eq!(vars(json, ""), None);
        assert_eq!(vars(json, "{"), None);
        assert_eq!(vars(json, "[]"), None);
        assert_eq!(vars(None, r#"{"variables":1}"#), None);
    }

    #[test]
    fn recognises_graphql_requests() {
        let get = req(Method::GET, "/x", None);
        assert!(!looks_like_graphql_request(&get, &bytes("")));
        assert!(looks_like_graphql_request(&get, &bytes("{ping}")));
        let query = req(Method::GET, "/x?query=%7Bping%7D", None);
        assert!(looks_like_graphql_request(&query, &bytes("")));
    }

    #[test]
    fn only_a_bare_typename_counts_as_a_health_probe() {
        for q in [
            "{__typename}",
            "query { __typename }",
            "mutation { __typename }",
            "subscription { __typename }",
        ] {
            assert!(is_typename_health_probe(q), "{q}");
        }
        for q in [
            "{",
            "{ping}",
            "{__typename ping}",
            "{a: __typename}",
            "{__typename(a: 1)}",
            "{__typename @x}",
            "{__typename { a }}",
            "{... { __typename }}",
            "query ($a: Int) { __typename }",
            "query @x { __typename }",
            "mutation ($a: Int) { __typename }",
            "mutation @x { __typename }",
            "subscription ($a: Int) { __typename }",
            "subscription @x { __typename }",
            "{__typename} {__typename}",
            "fragment F on T { __typename }",
        ] {
            assert!(!is_typename_health_probe(q), "{q}");
        }
    }

    #[test]
    fn strips_only_suggestion_text() {
        let strip = |s: &str| {
            strip_graphql_field_suggestions(s.as_bytes())
                .map(|b| serde_json::from_slice::<serde_json::Value>(&b).unwrap())
        };
        let v = strip(
            r#"{"errors":[{"message":"Bad. Did you mean \"a\"?"},{"message":"did you mean b?"},{"code":1},{"message":2},{"message":"plain"}]}"#,
        )
        .unwrap();
        assert_eq!(v["errors"][0]["message"], "Bad.");
        assert_eq!(v["errors"][1]["message"], "");
        assert_eq!(v["errors"][3]["message"], 2);
        assert_eq!(v["errors"][4]["message"], "plain");
        assert!(strip(r#"{"errors":[{"message":"plain"}]}"#).is_none());
        assert!(strip(r#"{"errors":"x"}"#).is_none());
        assert!(strip(r#"{"data":"\"errors\""}"#).is_none());
        assert!(strip(r#"{"errors""#).is_none());
    }

    #[test]
    fn batches_need_a_json_array_body() {
        let batched = |ct: Option<&str>, b: &str| {
            batch_len(&req(Method::POST, "/graphql", ct), &bytes(b)).is_some()
        };
        assert!(batched(Some("application/json"), "[]"));
        assert!(batched(Some("application/graphql+json"), "[]"));
        assert!(!batched(Some("application/json"), "{}"));
        assert!(!batched(Some("application/json"), "["));
        assert!(!batched(Some("application/json"), ""));
        assert!(!batched(Some("text/plain"), "[]"));
    }

    #[test]
    fn depth_covers_every_operation_and_selection_kind() {
        for op in ["", "query", "mutation", "subscription"] {
            assert_eq!(depth(&format!("{op} {{ a {{ b }} c }}")), 2, "{op}");
        }
        assert_eq!(depth("{ ... on T { a } }"), 2);
        assert_eq!(depth("{ ...Missing }"), 1);
        assert_eq!(depth("{ ...F } fragment F on T { a { b } }"), 3);
        // A cycle ends instead of recursing forever.
        assert_eq!(
            depth("{ ...A } fragment A on T { ...B } fragment B on T { ...A }"),
            3
        );
    }

    #[test]
    fn counts_aliases_and_directives_everywhere() {
        for op in ["", "query", "mutation", "subscription"] {
            let doc = graphql_parser::parse_query::<String>(&format!(
                "{op} {{ x: a @d ... on T @d {{ y: b }} ...F @d }} fragment F on T @d {{ z: c }}"
            ))
            .unwrap()
            .into_static();
            let stats = count_aliases_and_directives(&doc);
            assert_eq!((stats.aliases, stats.directives), (3, 4), "{op}");
        }
    }

    #[test]
    fn cost_covers_every_operation_and_selection_kind() {
        let cfg = cfg_base();
        for op in ["", "query", "mutation", "subscription"] {
            assert_eq!(cost(&format!("{op} {{ a {{ b }} c }}"), &cfg), 4.5, "{op}");
        }
        assert_eq!(cost("{ ... on T { a b } }", &cfg), 2.0);
        assert_eq!(cost("{ ...Missing }", &cfg), 0.0);
        assert_eq!(cost("{ ...F } fragment F on T { ...F }", &cfg), 1000.0);
        let flat = GraphqlSecurityConfig {
            cost_flatten_fragments: true,
            ..cfg_base()
        };
        assert_eq!(cost("{ a { b } }", &flat), 3.0);
    }

    #[test]
    fn page_size_multiplies_cost_once_and_never_lowers_it() {
        let cfg = cfg_base();
        assert_eq!(cost("{ a(x: 1, last: 5) }", &cfg), 5.0);
        assert_eq!(cost("{ a(first: 5, last: 5) }", &cfg), 5.0);
        assert_eq!(cost("{ a(first: 0) }", &cfg), 1.0);
        assert_eq!(cost("{ a(first: -10) }", &cfg), 1.0);
    }

    #[test]
    fn token_count_handles_every_lexical_form() {
        assert_eq!(count_graphql_tokens("\u{feff}{a}"), 3);
        assert_eq!(count_graphql_tokens(r#""""a \""" b""" x"#), 2);
        assert_eq!(count_graphql_tokens(r#""""unterminated"#), 1);
        assert_eq!(count_graphql_tokens(r#""a \" b" x"#), 2);
        assert_eq!(count_graphql_tokens(r#""unterminated \"#), 1);
        assert_eq!(count_graphql_tokens("1 -2 3.5e+10"), 3);
        assert_eq!(count_graphql_tokens("- . ; é"), 0);
        assert_eq!(count_graphql_tokens("!$&():=@[]{|}"), 13);
        assert_eq!(count_graphql_tokens("# only a comment"), 0);
    }

    #[test]
    fn limits_let_queries_at_the_limit_through() {
        let cfg = GraphqlSecurityConfig {
            max_query_bytes: Some(20),
            max_tokens: Some(10),
            max_depth: Some(2),
            max_aliases: Some(1),
            max_directives: Some(1),
            max_cost: Some(4),
            ..cfg_base()
        };
        assert_eq!(graphql_post(&cfg, "{x:a@d{b}}"), None);
        assert_eq!(
            graphql_post(&cfg, "{x:a y:b}"),
            Some("graphql_aliases_exceeded")
        );
        assert_eq!(
            graphql_post(&cfg, "{a @c @d}"),
            Some("graphql_directives_exceeded")
        );
        assert_eq!(
            graphql_post(&cfg, "{a{b{c}}}"),
            Some("graphql_depth_exceeded")
        );
        assert_eq!(
            graphql_post(&cfg, "{a b c d e}"),
            Some("graphql_cost_exceeded")
        );
    }

    #[test]
    fn requests_without_a_query_pass() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            block_batch: true,
            block_invalid_query: true,
            allow_introspection_header: Some("not a header name".into()),
            ..cfg_base()
        };
        let json = Some("application/json");
        assert_eq!(
            reason(&cfg, &req(Method::POST, "/graphql", json), "{}"),
            None
        );
        assert_eq!(reason(&cfg, &req(Method::GET, "/health", None), ""), None);
        // An unusable bypass header never switches the check off.
        assert_eq!(
            graphql_post(&cfg, "{__schema{types{name}}}"),
            Some("graphql_introspection_blocked")
        );
    }

    #[test]
    fn blocks_percent_encoded_introspection_in_the_query_string() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            allow_get: true,
            ..cfg_base()
        };
        let r = req(Method::GET, "/graphql?query=%7B%5F_schema%7Ba%7D%7D", None);
        assert_eq!(reason(&cfg, &r, ""), Some("graphql_introspection_blocked"));
        let raw = req(Method::GET, "/graphql?{__schema{a}}", None);
        assert_eq!(
            reason(&cfg, &raw, ""),
            Some("graphql_introspection_blocked")
        );
        assert!(contains_introspection_bytes(b"__type"));
    }

    const PROBE: &str = "/graphql?query=%7B__typename%7D";

    fn nested(levels: usize) -> String {
        format!("{}a{}", "{a".repeat(levels), "}".repeat(levels))
    }

    #[test]
    fn a_harmless_url_query_does_not_hide_the_body() {
        let cfg = GraphqlSecurityConfig {
            max_query_bytes: Some(2000),
            max_tokens: Some(100),
            max_depth: Some(5),
            max_aliases: Some(2),
            max_directives: Some(2),
            max_cost: Some(50),
            block_invalid_query: true,
            ..cfg_base()
        };
        for (query, want) in [
            ("{ok}".to_string(), None),
            (nested(10), Some("graphql_depth_exceeded")),
            ("{a:x b:x c:x}".into(), Some("graphql_aliases_exceeded")),
            ("{a @x @x @x}".into(), Some("graphql_directives_exceeded")),
            ("{a(first: 999)}".into(), Some("graphql_cost_exceeded")),
            ("{a }".repeat(50), Some("graphql_max_tokens_exceeded")),
            (" ".repeat(2001), Some("graphql_query_too_large")),
            ("{".into(), Some("graphql_invalid_query")),
        ] {
            let json = serde_json::json!({ "query": query }).to_string();
            for uri in ["/graphql", PROBE] {
                let r = req(Method::POST, uri, Some("application/json"));
                assert_eq!(reason(&cfg, &r, &json), want, "{uri} {query}");
                let r = req(Method::POST, uri, Some("application/graphql"));
                assert_eq!(reason(&cfg, &r, &query), want, "{uri} {query}");
            }
        }
    }

    #[test]
    fn a_body_does_not_hide_the_url_query() {
        let cfg = GraphqlSecurityConfig {
            max_depth: Some(5),
            ..cfg_base()
        };
        let uri = format!(
            "/graphql?query={}",
            nested(10).replace('{', "%7B").replace('}', "%7D")
        );
        let r = req(Method::POST, &uri, Some("application/json"));
        assert_eq!(
            reason(&cfg, &r, r#"{"query":"{ok}"}"#),
            Some("graphql_depth_exceeded")
        );
    }

    #[test]
    fn an_unparsable_url_query_does_not_hide_the_body() {
        let cfg = GraphqlSecurityConfig {
            max_depth: Some(5),
            block_invalid_query: false,
            ..cfg_base()
        };
        let json = serde_json::json!({ "query": nested(10) }).to_string();
        let r = req(Method::POST, "/graphql?trace=1", Some("application/json"));
        assert_eq!(reason(&cfg, &r, &json), Some("graphql_depth_exceeded"));
    }

    #[test]
    fn every_repeated_url_parameter_is_checked() {
        let cfg = GraphqlSecurityConfig {
            allow_get: false,
            block_introspection: true,
            max_variables_keys: Some(1),
            ..cfg_base()
        };
        let get = |extra: &str| {
            let r = req(Method::GET, &format!("{PROBE}&{extra}"), None);
            reason(&cfg, &r, "")
        };
        assert_eq!(get("query=%7B__typename%7D"), None);
        assert_eq!(get("query=%7Busers%7D"), Some("graphql_get_disabled"));
        assert_eq!(
            get("query=%7B%5F%5Fschema%7Bx%7D%7D"),
            Some("graphql_introspection_blocked")
        );
        let two = "%7B%22a%22%3A1%2C%22b%22%3A2%7D";
        assert_eq!(
            get(&format!("variables=%7B%7D&variables={two}")),
            Some("graphql_variables_keys_exceeded")
        );
    }

    #[test]
    fn url_variables_do_not_hide_the_body_variables() {
        let cfg = GraphqlSecurityConfig {
            max_variables_keys: Some(1),
            ..cfg_base()
        };
        let r = req(
            Method::POST,
            "/graphql?query=%7Ba%7D&variables=%7B%7D",
            Some("application/json"),
        );
        assert_eq!(
            reason(&cfg, &r, r#"{"query":"{a}","variables":{"a":1,"b":2}}"#),
            Some("graphql_variables_keys_exceeded")
        );
    }

    /// `n` fragments that each spread the next one `width` times.
    #[test]
    fn every_operation_in_a_batch_is_checked() {
        let cfg = GraphqlSecurityConfig {
            max_query_bytes: Some(2000),
            max_tokens: Some(100),
            max_depth: Some(5),
            max_aliases: Some(2),
            max_directives: Some(2),
            max_cost: Some(50),
            block_invalid_query: true,
            ..cfg_base()
        };
        for (query, want) in [
            ("{ok}".to_string(), None),
            (nested(10), Some("graphql_depth_exceeded")),
            ("{a:x b:x c:x}".into(), Some("graphql_aliases_exceeded")),
            ("{a @x @x @x}".into(), Some("graphql_directives_exceeded")),
            ("{a(first: 999)}".into(), Some("graphql_cost_exceeded")),
            ("{a }".repeat(50), Some("graphql_max_tokens_exceeded")),
            (" ".repeat(2001), Some("graphql_query_too_large")),
            ("{".into(), Some("graphql_invalid_query")),
        ] {
            let op = serde_json::json!({ "query": query });
            let ok = serde_json::json!({ "query": "{ok}" });
            let not_an_operation = serde_json::json!(1);
            for batch in [
                serde_json::json!([op]),
                serde_json::json!([op, ok]),
                serde_json::json!([not_an_operation, ok, op]),
            ] {
                for ct in ["application/json", "application/graphql+json"] {
                    let r = req(Method::POST, "/graphql", Some(ct));
                    assert_eq!(reason(&cfg, &r, &batch.to_string()), want, "{ct} {batch}");
                }
            }
        }
    }

    #[test]
    fn enforces_max_batch_operations() {
        let cfg = GraphqlSecurityConfig {
            max_batch_operations: Some(2),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let batch = |n: usize| format!("[{}]", vec![r#"{"query":"{a}"}"#; n].join(","));
        let too_large = Some("graphql_batch_too_large");
        assert_eq!(reason(&cfg, &r, r#"{"query":"{a}"}"#), None);
        assert_eq!(reason(&cfg, &r, &batch(2)), None);
        assert_eq!(reason(&cfg, &r, &batch(3)), too_large);
        // Elements without a query (e.g. persisted queries) count as well.
        assert_eq!(reason(&cfg, &r, "[{},{},{}]"), too_large);
        assert_eq!(reason(&cfg_base(), &r, &batch(500)), None);

        let blocked = GraphqlSecurityConfig {
            block_batch: true,
            ..cfg
        };
        assert_eq!(
            reason(&blocked, &r, &batch(1)),
            Some("graphql_batch_blocked")
        );
    }

    #[test]
    fn variables_of_every_batched_operation_are_checked() {
        let cfg = GraphqlSecurityConfig {
            max_variables_keys: Some(1),
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let batch = |second: &str| {
            format!(
                r#"[{{"query":"{{a}}","variables":{{"a":1}}}},{{"query":"{{a}}","variables":{second}}}]"#
            )
        };
        assert_eq!(reason(&cfg, &r, &batch(r#"{"a":1}"#)), None);
        assert_eq!(
            reason(&cfg, &r, &batch(r#"{"a":1,"b":2}"#)),
            Some("graphql_variables_keys_exceeded")
        );
    }

    #[test]
    fn json_escapes_do_not_hide_introspection() {
        let cfg = GraphqlSecurityConfig {
            block_introspection: true,
            ..cfg_base()
        };
        let r = req(Method::POST, "/graphql", Some("application/json"));
        let op = r#"{"query":"{\u005f_schema{a}}"}"#;
        for body in [op.to_string(), format!("[{op}]")] {
            assert_eq!(
                reason(&cfg, &r, &body),
                Some("graphql_introspection_blocked"),
                "{body}"
            );
        }
    }

    #[test]
    fn strips_suggestions_from_every_batched_response() {
        let body = br#"[{"data":1},{"errors":[{"message":"No x. Did you mean y?"}]},2]"#;
        let out = strip_graphql_field_suggestions(body).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&out).unwrap(),
            serde_json::json!([{"data":1},{"errors":[{"message":"No x."}]},2])
        );
        assert!(strip_graphql_field_suggestions(br#"[{"errors":[]}]"#).is_none());
    }

    fn fragment_chain(n: usize, width: usize) -> String {
        let mut q = String::from("{ ...F0 }");
        for i in 0..n {
            let spread = format!(" ...F{}", i + 1).repeat(width);
            q.push_str(&format!(" fragment F{i} on T {{{spread} }}"));
        }
        q.push_str(&format!(" fragment F{n} on T {{ a }}"));
        q
    }

    #[test]
    fn nested_fragments_are_measured_in_linear_time() {
        // Written out, this is 2^60 fields: it would never finish if spreads were expanded.
        let q = fragment_chain(60, 2);
        assert_eq!(depth(&q), 62);
        assert_eq!(cost(&q, &cfg_base()), 2f64.powi(60));

        // The same with a cycle at the end, which must not bring the expansion back.
        let q = q.replace("F60 on T { a }", "F60 on T { ...F0 ...F0 }");
        assert!(depth(&q) >= 61);
        assert!(cost(&q, &cfg_base()) >= 2f64.powi(60));
    }

    #[test]
    fn a_long_fragment_chain_does_not_overflow_the_stack() {
        let q = fragment_chain(20_000, 1);
        assert_eq!(depth(&q), 20_002);
        assert_eq!(cost(&q, &cfg_base()), 1.0);
    }
}
