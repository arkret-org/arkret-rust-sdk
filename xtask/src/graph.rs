use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use cargo_metadata::{DependencyKind, Metadata, MetadataCommand};

use crate::Result;
use crate::policy::*;

type Graph<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;
pub fn metadata() -> Result<Metadata> {
    Ok(MetadataCommand::new()
        .no_deps()
        .other_options(vec!["--locked".into()])
        .exec()?)
}

fn policy() -> Graph<'static> {
    ALLOWED_EDGES
        .iter()
        .map(|&(name, edges)| (name, edges.iter().copied().collect()))
        .collect()
}

fn direct(graph: &Graph<'_>) -> Vec<String> {
    let allowed = policy();
    let mut errors = Vec::new();
    for name in allowed.keys() {
        if !graph.contains_key(name) {
            errors.push(format!("{name}: obsolete registration"))
        }
    }
    for (&name, edges) in graph {
        let Some(expected) = allowed.get(name) else {
            errors.push(format!("{name}: crate is not registered"));
            continue;
        };
        for dep in expected.difference(edges) {
            errors.push(format!("{name}: obsolete allowed edge -> {dep}"))
        }
        for dep in edges.difference(expected) {
            errors.push(format!("{name}: forbidden edge -> {dep}"))
        }
    }
    errors
}

const RUNTIME: &[&str] = &[
    "arkret-http-client",
    "arkret-mls",
    "arkret-server",
    "arkret-egress-reqwest",
    "reqwest",
    "openmls",
    "salvo",
    "tokio",
];

fn forbidden(owner: &str, dep: &str) -> bool {
    (owner == "arkret" && RUNTIME.contains(&dep))
        || (DATA_CRATES.contains(&owner) && FORBIDDEN_THIRD_PARTY.contains(&dep))
        || (KERNEL_CRATES.contains(&owner) && FORBIDDEN_KERNEL_EXTENSION_CRATES.contains(&dep))
}

pub fn layering(data: &Metadata) -> Result<()> {
    let graph: Graph<'_> = data
        .workspace_packages()
        .into_iter()
        .filter(|p| p.name != "arkret")
        .map(|p| {
            (
                p.name.as_str(),
                p.dependencies
                    .iter()
                    .filter(|d| d.kind == DependencyKind::Normal && d.name.starts_with("arkret"))
                    .map(|d| d.name.as_str())
                    .collect(),
            )
        })
        .collect();
    let mut errors = direct(&graph);
    // Resolve each root independently to avoid unifying unrelated features.
    for owner in DATA_CRATES
        .iter()
        .chain(KERNEL_CRATES)
        .copied()
        .chain(["arkret"])
        .collect::<BTreeSet<_>>()
    {
        let tree = Command::new(env!("CARGO"))
            .args([
                "tree",
                "--locked",
                "-p",
                owner,
                "--no-default-features",
                "--edges",
                "normal",
                "--prefix",
                "none",
                "--color",
                "never",
            ])
            .output()?;
        if !tree.status.success() {
            return Err(String::from_utf8_lossy(&tree.stderr).into_owned().into());
        }
        let output = String::from_utf8(tree.stdout)?;
        let names: BTreeSet<_> = output
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        if !names.contains(owner) {
            return Err(format!("missing tree root {owner}").into());
        }
        for dep in names {
            if forbidden(owner, dep) {
                errors.push(format!("{owner}: forbidden normal dependency {dep}"))
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n").into());
    }
    println!("layering OK: {} registered crates", graph.len());
    Ok(())
}

fn validate(graph: &Graph<'_>, order: &[&str]) -> Result<()> {
    let mut seen = BTreeSet::new();
    for &name in order {
        let deps = graph
            .get(name)
            .ok_or_else(|| format!("unknown or unpublished crate {name}"))?;
        if !deps.is_subset(&seen) {
            return Err(format!(
                "{name} precedes dependencies {:?}",
                deps.difference(&seen).collect::<Vec<_>>()
            )
            .into());
        }
        if !seen.insert(name) {
            return Err(format!("duplicate crate {name}").into());
        }
    }
    if let Some(missing) = graph.keys().find(|name| !seen.contains(**name)) {
        return Err(format!("missing {missing}").into());
    }
    Ok(())
}

fn sorted<'a>(mut graph: Graph<'a>) -> Result<Vec<&'a str>> {
    let mut order = vec![];
    while !graph.is_empty() {
        let (&next, _) = graph
            .iter()
            .find(|(_, deps)| deps.is_empty())
            .ok_or_else(|| format!("cycle: {graph:?}"))?;
        order.push(next);
        graph.remove(next);
        for deps in graph.values_mut() {
            deps.remove(next);
        }
    }
    Ok(order)
}

pub fn publish(data: &Metadata, print: bool) -> Result<()> {
    let packages = data.workspace_packages();
    let names: BTreeSet<_> = packages.iter().map(|p| p.name.as_str()).collect();
    let graph: Graph<'_> = packages
        .into_iter()
        .filter(|p| p.publish.as_ref().is_none_or(|list| !list.is_empty()))
        .map(|p| {
            (
                p.name.as_str(),
                p.dependencies
                    .iter()
                    .filter(|d| {
                        d.kind != DependencyKind::Development && names.contains(d.name.as_str())
                    })
                    .map(|d| d.name.as_str())
                    .collect(),
            )
        })
        .collect();
    for (owner, deps) in &graph {
        for dep in deps {
            if !graph.contains_key(dep) {
                return Err(format!("{owner}: unpublished dependency {dep}").into());
            }
        }
    }
    if print {
        println!("{}", sorted(graph)?.join("\n"));
        return Ok(());
    }
    let workflow = std::fs::read_to_string(".github/workflows/release-crates.yml")?;
    let mut lines = workflow.lines();
    lines
        .find(|line| line.trim_end() == "      CRATES: >-")
        .ok_or("missing CRATES block")?;
    let order: Vec<_> = lines
        .take_while(|line| line.starts_with("        "))
        .flat_map(str::split_whitespace)
        .collect();
    validate(&graph, &order)?;
    println!("valid publish order ({} crates)", order.len());
    Ok(())
}

#[test]
fn publish_order() {
    let mut graph = Graph::from([("b", BTreeSet::from(["a"])), ("a", BTreeSet::new())]);
    assert_eq!(sorted(graph.clone()).unwrap(), ["a", "b"]);
    validate(&graph, &["a", "b"]).unwrap();
    for bad in [&["b", "a"][..], &["a"], &["a", "b", "b"], &["a", "x"]] {
        assert!(validate(&graph, bad).is_err());
    }
    graph.get_mut("a").unwrap().insert("b");
    assert!(sorted(graph).is_err());
}

#[test]
fn layering_regressions() {
    let mut graph = policy();
    assert!(direct(&graph).is_empty());
    for (owner, dep) in [
        ("arkret-crypto", "arkret-identity"),
        ("arkret-deployment-contracts", "arkret-http-client"),
        ("arkret-deployment-contracts", "arkret-server"),
        ("arkret-models-crypto", "arkret-models-applet"),
        ("arkret-models-applet", "arkret-crypto"),
        ("arkret-models-discovery", "arkret-models-collaboration"),
        ("arkret-test-kit", "arkret-server"),
        ("arkret-test-kit", "arkret-http-client"),
        ("arkret-test-kit", "arkret"),
        ("arkret-models-collaboration", "arkret-identity"),
        ("arkret-identity", "arkret"),
        ("xtask", "arkret-wire"),
    ] {
        let mut changed = graph.clone();
        changed.get_mut(owner).unwrap().insert(dep);
        assert!(!direct(&changed).is_empty(), "{owner} -> {dep}");
    }
    graph.insert("arkret-unknown", BTreeSet::new());
    assert_eq!(direct(&graph).len(), 1);
    graph
        .get_mut("arkret-http-client")
        .unwrap()
        .remove("arkret-retry");
    assert_eq!(direct(&graph).len(), 2);
    for &owner in KERNEL_CRATES {
        for &dep in FORBIDDEN_KERNEL_EXTENSION_CRATES {
            assert!(forbidden(owner, dep))
        }
    }
    for &dep in FORBIDDEN_THIRD_PARTY {
        assert!(forbidden("arkret-models-applet", dep))
    }
    assert!(forbidden("arkret", "tokio"));
}
