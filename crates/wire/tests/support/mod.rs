use std::path::PathBuf;

pub fn artifact(name: &str) -> serde_json::Value {
    let dir = std::env::var_os("ARKRET_SPEC_ARTIFACTS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../arkret/spec/v1/artifacts")
        });
    let path = dir.join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    serde_json::from_slice(&bytes).unwrap()
}
