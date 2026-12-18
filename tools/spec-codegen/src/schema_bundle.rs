//! Embed the actual v1 schema documents and their logical fragment bindings.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::Value;

use crate::render::rust_string;
use crate::runtime_contracts::GeneratedOutput;

pub fn generate(root: &Path) -> Result<GeneratedOutput> {
    let mut documents = BTreeMap::new();
    for entry in fs::read_dir(root.join("schemas"))? {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let name = format!(
            "schemas/{}",
            path.file_name()
                .context("schema file name")?
                .to_string_lossy()
        );
        let document: Value =
            serde_json::from_slice(&fs::read(&path)?).with_context(|| format!("parse {name}"))?;
        if document.get("$id").is_some() {
            documents.insert(name, document);
        }
    }
    let catalog: Value =
        serde_json::from_slice(&fs::read(root.join("registry/contract-registry.json"))?)?;
    let rows = catalog
        .pointer("/schema_registry/schemas")
        .and_then(Value::as_array)
        .context("schema registry rows")?;
    let mut source = String::from(
        "// @generated; do not edit by hand.\n// Generator: tools/spec-codegen\n// Inputs: registry/contract-registry.json, schemas/*.json\n\n",
    );
    source.push_str("pub(crate) const SCHEMA_DOCUMENTS: &[(&str, &str)] = &[\n");
    for (file, document) in &documents {
        writeln!(
            source,
            "    ({}, {}),",
            rust_string(file),
            rust_string(&serde_json::to_string(document)?)
        )?;
    }
    source.push_str("];\n\npub(crate) const SCHEMA_BINDINGS: &[(&str, &str, Option<&str>)] = &[\n");
    for row in rows {
        let id = row["schema_id"].as_str().context("schema_id")?;
        let file = row["file"].as_str().context("schema file")?;
        let document = documents
            .get(file)
            .with_context(|| format!("missing {file} for {id}"))?;
        let fragment = match row.get("fragment").and_then(Value::as_str) {
            None => "None".to_owned(),
            Some(fragment) => {
                let pointer = fragment
                    .strip_prefix('#')
                    .context("schema fragment marker")?;
                if document.pointer(pointer).is_none() {
                    bail!("unresolved schema {id} fragment {fragment}");
                }
                format!("Some({})", rust_string(fragment))
            }
        };
        writeln!(
            source,
            "    ({}, {}, {fragment}),",
            rust_string(id),
            rust_string(file)
        )?;
    }
    source.push_str("];\n");
    Ok(GeneratedOutput {
        relative_path: "crates/schema/src/generated/schema_bundle.rs".into(),
        contents: source,
    })
}
