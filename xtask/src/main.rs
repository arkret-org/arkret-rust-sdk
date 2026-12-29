mod bindings;
mod graph;
mod policy;
mod types;

use std::process::Command;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const HELP: &str = "cargo xtask client-bindings | check-layering | check-publish-order [--print] | dep-matrix [ARGS] | lint types | audit identity [ARGS] | codegen --check | codegen models|http [ARGS]";
const ARTIFACTS: &str = "../arkret/spec/v1/artifacts";
fn run(program: &str, args: &[&str], tail: &[&str]) -> Result<()> {
    let status = Command::new(program).args(args).args(tail).status()?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1))
    }
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["--help" | "-h"] => {
            println!("{HELP}");
            Ok(())
        }
        ["client-bindings"] => bindings::print(),
        ["check-layering"] => graph::layering(&graph::metadata()?),
        ["check-publish-order"] | ["check-publish-order", "--print"] => {
            graph::publish(&graph::metadata()?, args.len() == 2)
        }
        ["lint", "types"] => types::check(),
        ["dep-matrix", tail @ ..] => run("python", &["-B", "tools/dep_matrix.py"], tail),
        ["audit", "identity", tail @ ..] => {
            run("python", &["-B", "tools/identity_type_audit.py"], tail)
        }
        ["codegen", "--check"] => run(
            "pwsh",
            &[
                "-NoProfile",
                "-File",
                "tools/sync-spec.ps1",
                "-ArtifactsDir",
                ARTIFACTS,
                "-Check",
            ],
            &[],
        ),
        ["codegen", kind @ ("models" | "http"), tail @ ..] => {
            let script = if *kind == "models" {
                "tools/generate-closed-models.py"
            } else {
                "tools/generate-http-operation-metadata.py"
            };
            run(
                "python",
                &[
                    "-B",
                    script,
                    "--artifacts-dir",
                    ARTIFACTS,
                    "--output-root",
                    ".",
                ],
                tail,
            )
        }
        _ => Err(HELP.into()),
    }
}
