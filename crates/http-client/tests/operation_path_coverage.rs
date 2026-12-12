//! Typed endpoints bind generated IDs. Their complete method/path round trip
//! is checked in request.rs, with live transport cases in the endpoint tests.
//! Keep an independent drift check for remaining protocol literals, including
//! request expectations. Discover source files directly so new modules are covered.

use std::collections::BTreeSet;
use std::path::Path;

use arkret_wire::SERVICE_OPERATION_DESCRIPTORS;

/// Literals that are deliberately not operation paths. Each entry states why,
/// because an unexplained entry here is indistinguishable from a suppressed
/// drift.
const NON_OPERATION_LITERALS: &[(&str, &str)] = &[
    (
        "/_arkret/self/",
        "client_internals.rs authentication-scope prefix test, not a request target",
    ),
    (
        "/_arkret/root/",
        "client_internals.rs authentication-scope prefix test, not a request target",
    ),
];

/// Collapse a concrete or templated path to its registry-comparable shape:
/// drop any query string, then reduce every `{...}` capture to `{}` so
/// `format!("…/{realm_id}/…")`, `format!("…/{}", id)` and the registry's
/// `{realm_id}` all agree.
fn normalise(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    let mut out = String::with_capacity(path.len());
    let mut depth = 0usize;
    for character in path.chars() {
        match character {
            '{' => {
                if depth == 0 {
                    out.push_str("{}");
                }
                depth += 1;
            }
            '}' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(character),
            _ => {}
        }
    }
    out
}

/// Pull every `"/_arkret/..."` string literal out of one source file.
fn arkret_path_literals(source: &str) -> Vec<String> {
    const OPENING: &str = "\"/_arkret/";
    let mut found = Vec::new();
    let mut rest = source;
    while let Some(start) = rest.find(OPENING) {
        let body = &rest[start + 1..];
        let Some(end) = body.find('"') else { break };
        found.push(body[..end].to_owned());
        rest = &body[end..];
    }
    found
}

fn registry_paths() -> BTreeSet<String> {
    SERVICE_OPERATION_DESCRIPTORS
        .iter()
        .map(|descriptor| normalise(descriptor.http_path))
        .collect()
}

fn unregistered_paths(literals: &[String], registered: &BTreeSet<String>) -> BTreeSet<String> {
    literals
        .iter()
        .filter(|literal| {
            let normalised = normalise(literal);
            !registered.contains(&normalised)
                && !NON_OPERATION_LITERALS
                    .iter()
                    .any(|(path, _)| *path == normalised)
        })
        .cloned()
        .collect()
}

fn visit_sources(directory: &Path, check: &mut impl FnMut(&Path, &str)) {
    for entry in std::fs::read_dir(directory).expect("client sources are readable") {
        let path = entry.unwrap().path();
        if path.is_dir() {
            visit_sources(&path, check);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            check(&path, &std::fs::read_to_string(&path).unwrap());
        }
    }
}

#[test]
fn every_client_path_is_a_registered_operation_path() {
    let registered = registry_paths();
    let mut unused: BTreeSet<_> = NON_OPERATION_LITERALS
        .iter()
        .map(|(path, _)| *path)
        .collect();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    visit_sources(&root, &mut |file, source| {
        let literals = arkret_path_literals(source);
        let unexpected = unregistered_paths(&literals, &registered);
        assert!(
            unexpected.is_empty(),
            "{}: unregistered literals: {unexpected:?}",
            file.display()
        );
        for literal in literals {
            unused.remove(normalise(&literal).as_str());
        }
    });
    assert!(unused.is_empty(), "stale path exemptions: {unused:?}");
}

#[test]
fn scanner_distinguishes_registered_templates_and_unregistered_literals() {
    let sample = r#"
        "/_arkret/describe"
        "/_arkret/self/realms/{id}/streams?limit=1"
        "/_arkret/unregistered"
        "/_arkret/self/"
    "#;
    assert_eq!(
        unregistered_paths(&arkret_path_literals(sample), &registry_paths()),
        BTreeSet::from(["/_arkret/unregistered".to_owned()])
    );
}

#[test]
fn normalise_reduces_captures_and_query_strings() {
    assert_eq!(
        normalise("/_arkret/self/realms/{realm_id}/spaces"),
        "/_arkret/self/realms/{}/spaces"
    );
    assert_eq!(
        normalise("/_arkret/self/keys/backups/{}"),
        "/_arkret/self/keys/backups/{}"
    );
    assert_eq!(
        normalise("/_arkret/self/events?cursor=x"),
        "/_arkret/self/events"
    );
    assert_eq!(normalise("/_arkret/describe"), "/_arkret/describe");
}
