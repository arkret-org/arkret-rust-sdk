use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match arkret_reference_validator::cli::run_from_env().await {
        Ok(passed) => {
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            eprintln!("arkret-reference-validator error: {error}");
            ExitCode::from(2)
        }
    }
}
