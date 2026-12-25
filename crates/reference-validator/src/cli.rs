//! Command-line interface for `arkret-reference-validator`.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use arkret_canonical::{DigestSuite, Timestamp};
use serde::Serialize;

use crate::authz_evaluator::evaluate_authorization_json;
use crate::core_reducer::replay_reducer_transcript_json;
use crate::error::{
    Result, ValidatorError, compute_file_sha256_digest, parse_public_key_argument,
    parse_signing_key_argument,
};
use crate::event_verifier::{EventVerificationOptions, ReferenceEventVerifier};
use crate::evidence::{
    ImplementationInteropReport, merge_implementation_reports, parse_implementation_report_json,
    sign_core_interop_evidence, verify_core_interop_evidence,
};
use crate::fixture_verifier::{verify_core_fixtures, verify_single_fixture};
use crate::interop_runner::{CoreInteropRunConfig, run_tier_0_core_interop};
use crate::jcs::evaluate_jcs;
use crate::snapshot_verifier::{SnapshotVerificationOptions, verify_snapshot_bundle_json};
use crate::stream_observer::verify_stream_bundle_json;
use crate::typed_id::validate_typed_id;

const USAGE_TEXT: &str = "\
Usage: arkret-reference-validator <subcommand> [options]

Subcommands:
  jcs [--verify-canonical] [--digest sha256|blake3] <input.json|->
  typed-id [--kind <id_kind>] <id_string>
  verify-event --spec-artifacts <dir> [--public-key <multibase|hex|base64url>] [--allow-published-fixture-material] <event.json|->
  verify-stream --spec-artifacts <dir> [--public-key <multibase|hex|base64url>] <stream-bundle.json|->
  verify-snapshot --spec-artifacts <dir> [--public-key <multibase|hex|base64url>] <snapshot-bundle.json|->
  evaluate-authz <authz-input.json|->
  replay-reducer --spec-artifacts <dir> <transcript.json|->
  verify-fixture --spec-artifacts <dir> (<fixture.json> | --all-core)
  run-core-interop --station-url <url> --spec-artifacts <dir> --implementation-id <id> --implementation-version <ver> --artifact-digest <sha256:64hex> [--dpop-session-file <path>] [--tls-ca-pem <path>] [--allow-insecure-localhost] [--transcript-dir <dir>] --output <report.json>
  merge-evidence --spec-artifacts <dir> --specification-revision <40hex> [--runner-artifact-digest <sha256:64hex>] [--signing-key-file <path> --issuer-did <did_core_id> --verification-method <did_url>] [--allow-published-fixture-material] --output <core-interop-evidence.json> <report1.json> <report2.json> [reportN.json...]
  verify-evidence --spec-artifacts <dir> [--public-key <multibase|hex|base64url>] [--require-signature] [--allow-published-fixture-material] <core-interop-evidence.json|->
";

/// Entry point executing the CLI against `std::env::args()`.
///
/// Returns `Ok(true)` when validation/execution passes (`ExitCode::SUCCESS`),
/// `Ok(false)` when a well-formed validation/runner verdict fails (`ExitCode::from(1)`),
/// and `Err(...)` on CLI flag or I/O usage errors (`ExitCode::from(2)`).
pub async fn run_from_env() -> Result<bool> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    run_with_args(&args).await
}

pub async fn run_with_args(args: &[String]) -> Result<bool> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        eprint!("{USAGE_TEXT}");
        return Err(ValidatorError::CliUsage("missing subcommand".to_owned()));
    };
    let tail = &args[1..];

    match subcommand {
        "-h" | "--help" | "help" => {
            print!("{USAGE_TEXT}");
            Ok(true)
        }
        "jcs" => cmd_jcs(tail),
        "typed-id" => cmd_typed_id(tail),
        "verify-event" => cmd_verify_event(tail),
        "verify-stream" => cmd_verify_stream(tail),
        "verify-snapshot" => cmd_verify_snapshot(tail),
        "evaluate-authz" => cmd_evaluate_authz(tail),
        "replay-reducer" => cmd_replay_reducer(tail),
        "verify-fixture" => cmd_verify_fixture(tail),
        "run-core-interop" => cmd_run_core_interop(tail).await,
        "merge-evidence" => cmd_merge_evidence(tail),
        "verify-evidence" => cmd_verify_evidence(tail),
        other => Err(ValidatorError::CliUsage(format!(
            "unknown subcommand '{other}'\n\n{USAGE_TEXT}"
        ))),
    }
}

fn emit_json<T: Serialize>(verdict: &T) -> Result<()> {
    let rendered = serde_json::to_string_pretty(verdict)?;
    println!("{rendered}");
    Ok(())
}

fn read_input_bytes(path_or_dash: &str) -> Result<Vec<u8>> {
    if path_or_dash == "-" {
        let mut buf = Vec::new();
        std::io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    } else {
        Ok(std::fs::read(path_or_dash)?)
    }
}

fn next_flag_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| ValidatorError::CliUsage(format!("missing value for '{flag}'")))
}

fn cmd_jcs(args: &[String]) -> Result<bool> {
    let mut verify_canonical = false;
    let mut suite = DigestSuite::Sha256;
    let mut positional: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--verify-canonical" => verify_canonical = true,
            "--digest" => {
                let val = next_flag_value(args, &mut idx, "--digest")?;
                suite = match val {
                    "sha256" => DigestSuite::Sha256,
                    "blake3" => DigestSuite::Blake3,
                    other => {
                        return Err(ValidatorError::CliUsage(format!(
                            "unsupported --digest '{other}' (expected sha256 or blake3)"
                        )));
                    }
                };
            }
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown jcs flag '{arg}'"
                )));
            }
            arg => {
                if positional.replace(arg).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "jcs accepts exactly one <input.json|-> argument".to_owned(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let input_arg = positional
        .ok_or_else(|| ValidatorError::CliUsage("jcs requires <input.json|->".to_owned()))?;
    let bytes = read_input_bytes(input_arg)?;
    let verdict = evaluate_jcs(&bytes, verify_canonical, suite);
    emit_json(&verdict)?;
    Ok(verdict.canonical)
}

fn cmd_typed_id(args: &[String]) -> Result<bool> {
    let mut kind: Option<&str> = None;
    let mut positional: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--kind" => {
                kind = Some(next_flag_value(args, &mut idx, "--kind")?);
            }
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown typed-id flag '{arg}'"
                )));
            }
            arg => {
                if positional.replace(arg).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "typed-id accepts exactly one <id_string> argument".to_owned(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let id_str = positional
        .ok_or_else(|| ValidatorError::CliUsage("typed-id requires <id_string>".to_owned()))?;
    let verdict = validate_typed_id(id_str, kind);
    emit_json(&verdict)?;
    Ok(verdict.valid)
}

fn cmd_verify_event(args: &[String]) -> Result<bool> {
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut public_key = None;
    let mut allow_fixture = false;
    let mut input_path: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            "--public-key" => {
                let raw = next_flag_value(args, &mut idx, "--public-key")?;
                public_key = Some(parse_public_key_argument(raw)?);
            }
            "--allow-published-fixture-material" => allow_fixture = true,
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown verify-event flag '{arg}'"
                )));
            }
            arg => {
                if input_path.replace(arg).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "verify-event accepts exactly one <event.json|->".to_owned(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let spec_dir = spec_artifacts.ok_or_else(|| {
        ValidatorError::CliUsage("verify-event requires --spec-artifacts <dir>".to_owned())
    })?;
    let event_arg = input_path.ok_or_else(|| {
        ValidatorError::CliUsage("verify-event requires <event.json|->".to_owned())
    })?;
    let raw_bytes = read_input_bytes(event_arg)?;
    let verifier = ReferenceEventVerifier::from_spec_artifacts(&spec_dir)?;
    let verdict = verifier.verify_event_bytes(
        &raw_bytes,
        &EventVerificationOptions {
            public_key,
            allow_published_fixture_material: allow_fixture,
        },
    );
    emit_json(&verdict)?;
    Ok(verdict.valid)
}

fn cmd_verify_stream(args: &[String]) -> Result<bool> {
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut public_key = None;
    let mut input_path: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            "--public-key" => {
                let raw = next_flag_value(args, &mut idx, "--public-key")?;
                public_key = Some(parse_public_key_argument(raw)?);
            }
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown verify-stream flag '{arg}'"
                )));
            }
            arg => {
                if input_path.replace(arg).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "verify-stream accepts exactly one <stream-bundle.json|->".to_owned(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let spec_dir = spec_artifacts.ok_or_else(|| {
        ValidatorError::CliUsage("verify-stream requires --spec-artifacts <dir>".to_owned())
    })?;
    let bundle_arg = input_path.ok_or_else(|| {
        ValidatorError::CliUsage("verify-stream requires <stream-bundle.json|->".to_owned())
    })?;
    let raw_bytes = read_input_bytes(bundle_arg)?;
    let verdict = verify_stream_bundle_json(&spec_dir, &raw_bytes, public_key.as_ref())?;
    emit_json(&verdict)?;
    Ok(verdict.valid)
}

fn cmd_verify_snapshot(args: &[String]) -> Result<bool> {
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut public_key = None;
    let mut input_path: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            "--public-key" => {
                let raw = next_flag_value(args, &mut idx, "--public-key")?;
                public_key = Some(parse_public_key_argument(raw)?);
            }
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown verify-snapshot flag '{arg}'"
                )));
            }
            arg => {
                if input_path.replace(arg).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "verify-snapshot accepts exactly one <snapshot-bundle.json|->".to_owned(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let spec_dir = spec_artifacts.ok_or_else(|| {
        ValidatorError::CliUsage("verify-snapshot requires --spec-artifacts <dir>".to_owned())
    })?;
    let bundle_arg = input_path.ok_or_else(|| {
        ValidatorError::CliUsage("verify-snapshot requires <snapshot-bundle.json|->".to_owned())
    })?;
    let raw_bytes = read_input_bytes(bundle_arg)?;
    let verdict = verify_snapshot_bundle_json(
        &spec_dir,
        &raw_bytes,
        &SnapshotVerificationOptions { public_key },
    )?;
    emit_json(&verdict)?;
    Ok(verdict.valid)
}

fn cmd_evaluate_authz(args: &[String]) -> Result<bool> {
    if args.len() != 1 || args[0].starts_with("--") {
        return Err(ValidatorError::CliUsage(
            "evaluate-authz requires exactly one <authz-input.json|-> argument".to_owned(),
        ));
    }
    let raw_bytes = read_input_bytes(&args[0])?;
    let verdict = evaluate_authorization_json(&raw_bytes)?;
    emit_json(&verdict)?;
    Ok(verdict.allowed)
}

fn cmd_replay_reducer(args: &[String]) -> Result<bool> {
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut input_path: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown replay-reducer flag '{arg}'"
                )));
            }
            arg => {
                if input_path.replace(arg).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "replay-reducer accepts exactly one <transcript.json|->".to_owned(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let spec_dir = spec_artifacts.ok_or_else(|| {
        ValidatorError::CliUsage("replay-reducer requires --spec-artifacts <dir>".to_owned())
    })?;
    let transcript_arg = input_path.ok_or_else(|| {
        ValidatorError::CliUsage("replay-reducer requires <transcript.json|->".to_owned())
    })?;
    let raw_bytes = read_input_bytes(transcript_arg)?;
    let summary = replay_reducer_transcript_json(&spec_dir, &raw_bytes)?;
    emit_json(&summary)?;
    Ok(summary.valid)
}

fn cmd_verify_fixture(args: &[String]) -> Result<bool> {
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut all_core = false;
    let mut fixture_path: Option<PathBuf> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            "--all-core" => all_core = true,
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown verify-fixture flag '{arg}'"
                )));
            }
            arg => {
                if fixture_path.replace(PathBuf::from(arg)).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "verify-fixture accepts at most one <fixture.json> path".to_owned(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let spec_dir = spec_artifacts.ok_or_else(|| {
        ValidatorError::CliUsage("verify-fixture requires --spec-artifacts <dir>".to_owned())
    })?;
    if all_core == fixture_path.is_some() {
        return Err(ValidatorError::CliUsage(
            "verify-fixture requires either --all-core or a single <fixture.json>".to_owned(),
        ));
    }

    let summary = if all_core {
        verify_core_fixtures(&spec_dir)?
    } else {
        let target = fixture_path.expect("checked above");
        verify_single_fixture(&spec_dir, &target)?
    };
    emit_json(&summary)?;
    Ok(summary.valid)
}

async fn cmd_run_core_interop(args: &[String]) -> Result<bool> {
    let mut station_url: Option<String> = None;
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut implementation_id: Option<String> = None;
    let mut implementation_version: Option<String> = None;
    let mut artifact_digest: Option<String> = None;
    let mut specification_revision: Option<String> = None;
    let mut dpop_session_file: Option<PathBuf> = None;
    let mut tls_ca_pem: Option<PathBuf> = None;
    let mut allow_insecure_localhost = false;
    let mut signing_key_file: Option<PathBuf> = None;
    let mut issuer_did: Option<String> = None;
    let mut verification_method: Option<String> = None;
    let mut transcript_dir: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--station-url" => {
                station_url = Some(next_flag_value(args, &mut idx, "--station-url")?.to_owned());
            }
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            "--implementation-id" => {
                implementation_id =
                    Some(next_flag_value(args, &mut idx, "--implementation-id")?.to_owned());
            }
            "--implementation-version" => {
                implementation_version =
                    Some(next_flag_value(args, &mut idx, "--implementation-version")?.to_owned());
            }
            "--artifact-digest" => {
                artifact_digest =
                    Some(next_flag_value(args, &mut idx, "--artifact-digest")?.to_owned());
            }
            "--specification-revision" => {
                specification_revision =
                    Some(next_flag_value(args, &mut idx, "--specification-revision")?.to_owned());
            }
            "--dpop-session-file" => {
                dpop_session_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--dpop-session-file",
                )?));
            }
            "--tls-ca-pem" => {
                tls_ca_pem = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--tls-ca-pem",
                )?));
            }
            "--allow-insecure-localhost" => allow_insecure_localhost = true,
            "--signing-key-file" => {
                signing_key_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--signing-key-file",
                )?));
            }
            "--issuer-did" => {
                issuer_did = Some(next_flag_value(args, &mut idx, "--issuer-did")?.to_owned());
            }
            "--verification-method" => {
                verification_method =
                    Some(next_flag_value(args, &mut idx, "--verification-method")?.to_owned());
            }
            "--transcript-dir" => {
                transcript_dir = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--transcript-dir",
                )?));
            }
            "--output" => {
                output_path = Some(PathBuf::from(next_flag_value(args, &mut idx, "--output")?));
            }
            other => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown run-core-interop argument '{other}'"
                )));
            }
        }
        idx += 1;
    }

    let _ = (
        specification_revision,
        signing_key_file,
        issuer_did,
        verification_method,
    );
    let output = output_path.ok_or_else(|| {
        ValidatorError::CliUsage("run-core-interop requires --output <report.json>".to_owned())
    })?;
    let transcript_output_dir = transcript_dir.or_else(|| output.parent().map(Path::to_path_buf));

    let config = CoreInteropRunConfig {
        station_url: station_url.ok_or_else(|| {
            ValidatorError::CliUsage("run-core-interop requires --station-url <url>".to_owned())
        })?,
        spec_artifacts_dir: spec_artifacts.ok_or_else(|| {
            ValidatorError::CliUsage("run-core-interop requires --spec-artifacts <dir>".to_owned())
        })?,
        implementation_id: implementation_id.ok_or_else(|| {
            ValidatorError::CliUsage(
                "run-core-interop requires --implementation-id <id>".to_owned(),
            )
        })?,
        implementation_version: implementation_version.ok_or_else(|| {
            ValidatorError::CliUsage(
                "run-core-interop requires --implementation-version <ver>".to_owned(),
            )
        })?,
        artifact_digest: artifact_digest.ok_or_else(|| {
            ValidatorError::CliUsage(
                "run-core-interop requires --artifact-digest <sha256:64hex>".to_owned(),
            )
        })?,
        dpop_session_file,
        tls_ca_pem,
        allow_insecure_localhost,
        transcript_output_dir,
    };

    let report = run_tier_0_core_interop(&config).await?;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let rendered = serde_json::to_string_pretty(&report)?;
    std::fs::write(&output, format!("{rendered}\n"))?;
    println!("{rendered}");
    Ok(report.runner_result == "pass")
}

fn cmd_merge_evidence(args: &[String]) -> Result<bool> {
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut specification_revision: Option<String> = None;
    let mut runner_artifact_digest: Option<String> = None;
    let mut signing_key_file: Option<PathBuf> = None;
    let mut issuer_did: Option<String> = None;
    let mut verification_method: Option<String> = None;
    let mut allow_fixture = false;
    let mut output_path: Option<PathBuf> = None;
    let mut report_paths: Vec<PathBuf> = Vec::new();
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            "--specification-revision" => {
                specification_revision =
                    Some(next_flag_value(args, &mut idx, "--specification-revision")?.to_owned());
            }
            "--runner-artifact-digest" => {
                runner_artifact_digest =
                    Some(next_flag_value(args, &mut idx, "--runner-artifact-digest")?.to_owned());
            }
            "--signing-key-file" => {
                signing_key_file = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--signing-key-file",
                )?));
            }
            "--issuer-did" => {
                issuer_did = Some(next_flag_value(args, &mut idx, "--issuer-did")?.to_owned());
            }
            "--verification-method" => {
                verification_method =
                    Some(next_flag_value(args, &mut idx, "--verification-method")?.to_owned());
            }
            "--allow-published-fixture-material" => allow_fixture = true,
            "--output" => {
                output_path = Some(PathBuf::from(next_flag_value(args, &mut idx, "--output")?));
            }
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown merge-evidence flag '{arg}'"
                )));
            }
            arg => report_paths.push(PathBuf::from(arg)),
        }
        idx += 1;
    }

    let spec_dir = spec_artifacts.ok_or_else(|| {
        ValidatorError::CliUsage("merge-evidence requires --spec-artifacts <dir>".to_owned())
    })?;
    let spec_rev = specification_revision.ok_or_else(|| {
        ValidatorError::CliUsage(
            "merge-evidence requires --specification-revision <40hex>".to_owned(),
        )
    })?;
    let output = output_path.ok_or_else(|| {
        ValidatorError::CliUsage("merge-evidence requires --output <evidence.json>".to_owned())
    })?;
    if report_paths.len() < 2 {
        return Err(ValidatorError::CliUsage(
            "merge-evidence requires at least two implementation report JSON files".to_owned(),
        ));
    }

    let runner_digest = match runner_artifact_digest {
        Some(d) => d,
        None => {
            let exe_path = std::env::current_exe()?;
            compute_file_sha256_digest(&exe_path)?
        }
    };

    let mut reports: Vec<ImplementationInteropReport> = Vec::with_capacity(report_paths.len());
    for path in &report_paths {
        let raw = std::fs::read(path)?;
        reports.push(parse_implementation_report_json(&raw)?);
    }

    let mut evidence = merge_implementation_reports(
        &spec_dir,
        &spec_rev,
        &runner_digest,
        Timestamp::now(),
        reports,
    )?;

    if signing_key_file.is_some() || issuer_did.is_some() || verification_method.is_some() {
        let (Some(key_path), Some(did_str), Some(vm_str)) =
            (signing_key_file, issuer_did, verification_method)
        else {
            return Err(ValidatorError::CliUsage(
                "merge-evidence signing requires --signing-key-file, --issuer-did, and --verification-method together".to_owned(),
            ));
        };
        let key_text = std::fs::read_to_string(&key_path)?;
        let signing_key = parse_signing_key_argument(&key_text)?;
        sign_core_interop_evidence(
            &mut evidence,
            &did_str,
            &vm_str,
            &signing_key,
            allow_fixture,
        )?;
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let rendered = serde_json::to_string_pretty(&evidence)?;
    std::fs::write(&output, format!("{rendered}\n"))?;
    println!("{rendered}");

    let passing_count = evidence
        .implementations
        .iter()
        .filter(|r| r.runner_result == "pass")
        .map(|r| r.artifact_digest.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    Ok(passing_count >= 2)
}

fn cmd_verify_evidence(args: &[String]) -> Result<bool> {
    let mut spec_artifacts: Option<PathBuf> = None;
    let mut public_key = None;
    let mut require_signature = false;
    let mut allow_fixture = false;
    let mut input_path: Option<&str> = None;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "--spec-artifacts" => {
                spec_artifacts = Some(PathBuf::from(next_flag_value(
                    args,
                    &mut idx,
                    "--spec-artifacts",
                )?));
            }
            "--public-key" => {
                let raw = next_flag_value(args, &mut idx, "--public-key")?;
                public_key = Some(parse_public_key_argument(raw)?);
            }
            "--require-signature" => require_signature = true,
            "--allow-published-fixture-material" => allow_fixture = true,
            arg if arg.starts_with("--") => {
                return Err(ValidatorError::CliUsage(format!(
                    "unknown verify-evidence flag '{arg}'"
                )));
            }
            arg => {
                if input_path.replace(arg).is_some() {
                    return Err(ValidatorError::CliUsage(
                        "verify-evidence accepts exactly one <core-interop-evidence.json|->".into(),
                    ));
                }
            }
        }
        idx += 1;
    }

    let spec_dir = spec_artifacts.ok_or_else(|| {
        ValidatorError::CliUsage("verify-evidence requires --spec-artifacts <dir>".to_owned())
    })?;
    let ev_arg = input_path.ok_or_else(|| {
        ValidatorError::CliUsage(
            "verify-evidence requires <core-interop-evidence.json|->".to_owned(),
        )
    })?;
    let raw_bytes = read_input_bytes(ev_arg)?;
    let verdict = verify_core_interop_evidence(
        &spec_dir,
        &raw_bytes,
        public_key.as_ref(),
        require_signature,
        allow_fixture,
    )?;
    emit_json(&verdict)?;
    Ok(verdict.valid)
}
