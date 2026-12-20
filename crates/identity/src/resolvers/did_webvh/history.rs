use super::*;

pub(super) fn verified_document(
    did: &Did,
    document_bytes: &[u8],
    head: &Value,
) -> Result<W3cDidDocument> {
    let document: W3cDidDocument = serde_json::from_value(
        arkret_canonical::parse_json_rejecting_duplicate_keys_within(
            document_bytes,
            DID_WEB_MAX_DOCUMENT_BYTES,
        )?,
    )?;
    if document.id != *did {
        return Err(IdentityError::Protocol(
            "did:webvh document id mismatch".to_owned(),
        ));
    }
    document.validate()?;
    verify_document_matches_webvh_head(&document, head)?;
    Ok(document)
}

pub(super) fn parse_did_webvh_json_lines(bytes: &[u8]) -> Result<Vec<Value>> {
    if bytes.len() > DID_WEB_MAX_DOCUMENT_BYTES * 32 {
        return Err(IdentityError::Protocol(
            "did:webvh log exceeds maximum size".into(),
        ));
    }
    let mut raw_entries = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        raw_entries
            .push(arkret_canonical::parse_json_rejecting_duplicate_keys_within(line, bytes.len())?);
    }
    Ok(raw_entries)
}

/// Fail-closed verification of the entire current-entry/pre-rotation/spent-key
/// model. Every entry explicitly declares and is signed by its current root
/// key; after inception that key must match the previous entry's commitment,
/// and a previously activated root key can never become active again.
pub fn verify_did_webvh_v1_log(did: &Did, raw_entries: &[Value]) -> Result<VerifiedDidWebvhLog> {
    verify_did_webvh_v1_internal(did, raw_entries, true, None, false)
}

/// Verify generic WebVH SCID/hash-chain/proof/current-key integrity. Rotation
/// requires the previous entry's pre-rotation commitment, while a single-head
/// service or organization DID need not advertise a future key.
pub fn verify_did_webvh_v1_chain(did: &Did, raw_entries: &[Value]) -> Result<VerifiedDidWebvhLog> {
    verify_did_webvh_v1_internal(did, raw_entries, false, None, false)
}

/// Resolve the verified native log state at an explicit historical cut. Callers
/// must still validate all applicable witness material for their role.
pub fn verify_did_webvh_v1_history_at(
    did: &Did,
    raw_entries: &[Value],
    at: Timestamp,
    principal_profile: bool,
) -> Result<VerifiedDidWebvhLog> {
    verify_did_webvh_v1_internal(did, raw_entries, principal_profile, Some(at), false)
}

pub(super) fn webvh_is_terminal(entry: &DidWebvhLogEntry) -> bool {
    entry.parameters.get("deactivated").and_then(Value::as_bool) == Some(true)
}

pub(super) fn webvh_revoked() -> IdentityError {
    arkret_wire::WireError::ProtocolCode {
        code: arkret_wire::ErrorCode::DidRevoked,
        message: "did:webvh is deactivated".into(),
    }
    .into()
}

pub(super) fn verify_did_webvh_v1_internal(
    did: &Did,
    raw_entries: &[Value],
    principal_profile: bool,
    historical_at: Option<Timestamp>,
    allow_terminal_result: bool,
) -> Result<VerifiedDidWebvhLog> {
    verify_witness_parameters(raw_entries).map_err(|e| IdentityError::Protocol(e.to_string()))?;
    verify_controller_history(
        did,
        raw_entries,
        principal_profile,
        historical_at,
        allow_terminal_result,
    )
}

pub(super) fn verify_witness_parameters(raw_entries: &[Value]) -> WitnessResult<()> {
    for entry in raw_entries {
        if let Some(params) = entry.get("parameters") {
            parse_did_webvh_witness_policy(params)?;
        }
    }
    Ok(())
}

pub(super) fn verified_native_log(
    did: &Did,
    entries: &[Value],
    principal: bool,
    allow_terminal: bool,
) -> WitnessResult<VerifiedDidWebvhLog> {
    verify_witness_parameters(entries)?;
    Ok(verify_controller_history(
        did,
        entries,
        principal,
        None,
        allow_terminal,
    )?)
}

pub(super) fn verify_controller_history(
    did: &Did,
    raw_entries: &[Value],
    principal_profile: bool,
    historical_at: Option<Timestamp>,
    allow_terminal_result: bool,
) -> Result<VerifiedDidWebvhLog> {
    if did.method() != "webvh" {
        return Err(IdentityError::Protocol("DID is not did:webvh".to_owned()));
    }
    let scid = did_webvh_scid(did)
        .ok_or_else(|| IdentityError::Protocol("did:webvh DID has no SCID".to_owned()))?;
    if raw_entries.is_empty() {
        return Err(IdentityError::Protocol("did:webvh log is empty".to_owned()));
    }

    let entries = raw_entries
        .iter()
        .cloned()
        .map(serde_json::from_value)
        .collect::<std::result::Result<Vec<DidWebvhLogEntry>, _>>()?;
    if derive_webvh_scid(&scid, &raw_entries[0])? != scid {
        return Err(IdentityError::Protocol(
            "did:webvh SCID does not derive from initial entry".to_owned(),
        ));
    }

    let mut spent_keys = std::collections::BTreeSet::new();
    let mut previous_version_id: Option<&str> = None;
    let mut previous_next_hashes: Option<Vec<String>> = None;
    let mut active_update_keys = Vec::new();
    let mut effective_portable = false;
    let mut previous_state_id: Option<String> = None;

    for (index, (entry, raw)) in entries.iter().zip(raw_entries).enumerate() {
        let expected_sequence = index as u64 + 1;
        let (sequence, _) = entry.version_id.split_once('-').ok_or_else(|| {
            IdentityError::Protocol("did:webvh entry has malformed versionId".to_owned())
        })?;
        if sequence.parse::<u64>().ok() != Some(expected_sequence)
            || (sequence.len() > 1 && sequence.starts_with('0'))
        {
            return Err(IdentityError::Protocol(
                "did:webvh entry versions are not sequential".to_owned(),
            ));
        }
        if (index == 0 || entry.parameters.get("scid").is_some())
            && entry.parameters.get("scid").and_then(Value::as_str) != Some(scid.as_str())
        {
            return Err(IdentityError::Protocol(
                "did:webvh log entry SCID does not match DID".to_owned(),
            ));
        }
        if (index == 0 || entry.parameters.get("method").is_some())
            && entry.parameters.get("method").and_then(Value::as_str) != Some("did:webvh:1.0")
        {
            return Err(IdentityError::Protocol(
                "did:webvh log entry method must be did:webvh:1.0".to_owned(),
            ));
        }
        if index > 0 && entry.version_created_at < entries[index - 1].version_created_at {
            return Err(IdentityError::Protocol(
                "did:webvh versionTime regresses".to_owned(),
            ));
        }
        let parameters = entry.parameters.as_object().expect("validated above");
        let successor_effective_portable =
            arkret_wire::did_webvh_v1_effective_portable(effective_portable, parameters)?;
        let state_id = entry
            .state
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| IdentityError::Protocol("did:webvh log state omits id".to_owned()))?;
        let typed_state_id = Did::new(state_id.to_owned())?;
        if typed_state_id.method() != "webvh"
            || did_webvh_scid(&typed_state_id).as_deref() != Some(scid.as_str())
        {
            return Err(IdentityError::Protocol(
                "did:webvh portable state id changes method or SCID".to_owned(),
            ));
        }
        if let Some(previous_state_id) = previous_state_id.as_deref()
            && state_id != previous_state_id
        {
            if !effective_portable {
                return Err(arkret_wire::WireError::ProtocolCode {
                    code: arkret_wire::ErrorCode::DidMethodSuccessorInvalid,
                    message:
                        "did:webvh rename requires portable=true in its predecessor effective state"
                            .to_owned(),
                }
                .into());
            }
            let links_predecessor = entry
                .state
                .get("alsoKnownAs")
                .and_then(Value::as_array)
                .is_some_and(|aliases| {
                    aliases
                        .iter()
                        .any(|alias| alias.as_str() == Some(previous_state_id))
                });
            if !links_predecessor {
                return Err(arkret_wire::WireError::ProtocolCode {
                    code: arkret_wire::ErrorCode::DidMethodSuccessorInvalid,
                    message:
                        "did:webvh renamed state must include its direct predecessor in alsoKnownAs"
                            .to_owned(),
                }
                .into());
            }
        }
        let previous_anchor = previous_version_id.unwrap_or(scid.as_str());
        verify_webvh_entry_hash(&entry.version_id, previous_anchor, raw)?;

        let deactivated = match parameters.get("deactivated") {
            None | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) => true,
            _ => {
                return Err(IdentityError::Protocol(
                    "param_invalid: WebVH deactivated must be boolean".into(),
                ));
            }
        };
        if deactivated {
            if index == 0
                || index + 1 != entries.len()
                || entry.version_created_at <= entries[index - 1].version_created_at
            {
                return Err(IdentityError::Protocol(
                    "invalid terminal WebVH deactivation entry".into(),
                ));
            }
        }
        let prerotation = previous_next_hashes
            .as_ref()
            .is_some_and(|keys| !keys.is_empty());
        let current_keys = if deactivated && !prerotation && !parameters.contains_key("updateKeys")
        {
            active_update_keys.clone()
        } else {
            webvh_update_keys(&entry.parameters)?
        };
        if prerotation
            && deactivated
            && (current_keys.is_empty() || !parameters.contains_key("nextKeyHashes"))
        {
            return Err(IdentityError::Protocol(
                "terminal WebVH entry requires explicit committed update keys while pre-rotation is active".into(),
            ));
        }
        if current_keys.is_empty() && !deactivated {
            return Err(IdentityError::Protocol(
                "did:webvh entry must explicitly declare updateKeys".to_owned(),
            ));
        }
        ensure_unique_webvh_values("updateKeys", &current_keys)?;
        for key in &current_keys {
            arkret_canonical::decode_ed25519_multibase(key).map_err(|error| {
                IdentityError::Protocol(format!("did:webvh update key is not Ed25519: {error}"))
            })?;
            if spent_keys.contains(key)
                && !(deactivated && !prerotation && active_update_keys.contains(key))
            {
                return Err(IdentityError::Protocol(
                    "did:webvh spent update key cannot become active again".to_owned(),
                ));
            }
        }
        if index > 0 && previous_next_hashes.is_none() {
            return Err(IdentityError::Protocol(
                "did:webvh rotation has no previous nextKeyHashes authorization".to_owned(),
            ));
        }
        if let Some(committed_hashes) = &previous_next_hashes
            && (!deactivated || prerotation)
        {
            for key in &current_keys {
                let commitment = webvh_multihash_base58(key.as_bytes());
                if !committed_hashes.contains(&commitment) {
                    return Err(IdentityError::Protocol(
                        "did:webvh current update key was not committed by the previous entry"
                            .to_owned(),
                    ));
                }
            }
        }
        if principal_profile && !deactivated {
            let forbidden_roots = spent_keys
                .iter()
                .chain(current_keys.iter())
                .map(String::as_str)
                .collect::<Vec<_>>();
            arkret_signatures::webvh::validate_principal_did_document_profile(
                state_id,
                &entry.state,
                &forbidden_roots,
            )
            .map_err(|error| {
                IdentityError::Protocol(format!("invalid principal DID profile: {error}"))
            })?;
        }

        if entry.proof.is_empty() {
            return Err(IdentityError::Protocol(
                "did:webvh entry is missing its proof".to_owned(),
            ));
        }
        let signing_keys = if deactivated && !prerotation {
            &active_update_keys
        } else {
            &current_keys
        };
        if entry.proof.len() > signing_keys.len() {
            return Err(IdentityError::Protocol(
                "more proofs than authorized keys".into(),
            ));
        }
        let mut methods = std::collections::BTreeSet::new();
        for proof in &entry.proof {
            let verification_method = proof
                .get("verificationMethod")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    IdentityError::Protocol("did:webvh proof missing verificationMethod".to_owned())
                })?;
            let key_multibase = webvh_verification_method_key(verification_method);
            let exact_method = format!("did:key:{key_multibase}#{key_multibase}");
            if verification_method != exact_method || !methods.insert(verification_method) {
                return Err(IdentityError::Protocol(
                    "did:webvh proof verificationMethod is not canonical did:key form".to_owned(),
                ));
            }
            if !signing_keys.contains(&key_multibase) {
                return Err(IdentityError::Protocol(
                    "did:webvh proof key is not active in the current entry".to_owned(),
                ));
            }
            verify_webvh_proof(raw, proof, &key_multibase)?;
        }

        let next_hashes = webvh_next_key_hashes(&entry.parameters)?;
        let prerotation_exit_for_terminal = prerotation
            && parameters
                .get("nextKeyHashes")
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            && index + 2 == entries.len()
            && entries[index + 1]
                .parameters
                .get("deactivated")
                .and_then(Value::as_bool)
                == Some(true);
        if principal_profile
            && !deactivated
            && next_hashes.is_empty()
            && !prerotation_exit_for_terminal
        {
            return Err(IdentityError::Protocol(
                "did:webvh principal entry must declare nextKeyHashes".to_owned(),
            ));
        }
        ensure_unique_webvh_values("nextKeyHashes", &next_hashes)?;
        for activated_key in spent_keys.iter().chain(current_keys.iter()) {
            let activated_commitment = webvh_multihash_base58(activated_key.as_bytes());
            if next_hashes.contains(&activated_commitment) {
                return Err(IdentityError::Protocol(
                    "did:webvh nextKeyHashes cannot recommit an activated or spent update key"
                        .to_owned(),
                ));
            }
        }

        spent_keys.extend(current_keys.iter().cloned());
        active_update_keys = current_keys;
        previous_next_hashes = Some(next_hashes);
        previous_version_id = Some(&entry.version_id);
        previous_state_id = Some(state_id.to_owned());
        effective_portable = successor_effective_portable;
    }

    let head = entries.last().expect("non-empty checked above");
    if previous_state_id.as_deref() != Some(did.as_str()) {
        return Err(IdentityError::Protocol(
            "did:webvh resolved DID does not match the current log head id".to_owned(),
        ));
    }
    if webvh_is_terminal(head)
        && !allow_terminal_result
        && historical_at.is_none_or(|at| at >= head.version_created_at)
    {
        return Err(webvh_revoked());
    }
    let log = VerifiedDidWebvhLog {
        raw_entries: raw_entries.to_vec(),
        entries: entries.clone(),
        head_version_id: head.version_id.clone(),
        head_state: head.state.clone(),
        active_update_keys,
    };
    match historical_at {
        Some(at) => project_webvh_history(log, at),
        None => Ok(log),
    }
}

pub(super) fn project_webvh_history(
    mut log: VerifiedDidWebvhLog,
    at: Timestamp,
) -> Result<VerifiedDidWebvhLog> {
    if log
        .entries
        .last()
        .is_some_and(|head| webvh_is_terminal(head) && at >= head.version_created_at)
    {
        return Err(webvh_revoked());
    }
    let index = log
        .entries
        .iter()
        .rposition(|entry| entry.version_created_at <= at)
        .ok_or_else(|| {
            IdentityError::Protocol("no accepted WebVH history at requested time".into())
        })?;
    let selected = &log.entries[index];
    log.head_version_id = selected.version_id.clone();
    log.head_state = selected.state.clone();
    log.active_update_keys = webvh_update_keys(&selected.parameters)?;
    log.raw_entries.truncate(index + 1);
    log.entries.truncate(index + 1);
    Ok(log)
}

pub(super) fn verify_document_matches_webvh_head(
    document: &W3cDidDocument,
    head_state: &Value,
) -> Result<()> {
    let document_value = serde_json::to_value(document)?;
    let document_bytes = arkret_canonical::canonical::canonical_json_bytes(&document_value)
        .map_err(|error| {
            IdentityError::Protocol(format!("did:webvh document canonicalization: {error}"))
        })?;
    let head_bytes =
        arkret_canonical::canonical::canonical_json_bytes(head_state).map_err(|error| {
            IdentityError::Protocol(format!("did:webvh head canonicalization: {error}"))
        })?;
    if document_bytes != head_bytes {
        return Err(IdentityError::Protocol(
            "did:webvh did.json does not match the verified log head state".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn ensure_unique_webvh_values(field: &str, values: &[String]) -> Result<()> {
    let unique = values.iter().collect::<std::collections::BTreeSet<_>>();
    if unique.len() != values.len() {
        return Err(IdentityError::Protocol(format!(
            "did:webvh {field} contains duplicate values"
        )));
    }
    Ok(())
}

/// Recursively replace every string occurrence of `scid` with the
/// `{SCID}` placeholder inside `value`. `did:webvh` derives the SCID over
/// the initial entry with all SCID references blanked to this placeholder.
/// Derive the SCID from the initial log entry: replace SCID references
/// with `{SCID}`, also blank the `versionId` to the placeholder, drop the
/// `proof`, JCS-canonicalize, and take the multihash/multibase digest.
///
/// The pre-image construction is the SDK's single implementation
/// (`identity-did.md` §3.4.4) so the reverse substitution here is exactly the
/// inverse of what every producer applied.
pub(super) fn derive_webvh_scid(scid: &str, raw_first: &Value) -> Result<String> {
    let preliminary = arkret_signatures::webvh::skeleton::webvh_scid_preimage(raw_first, scid);
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&preliminary).map_err(|e| {
        IdentityError::Protocol(format!("did:webvh SCID canonicalization failed: {e}"))
    })?;
    Ok(webvh_multihash_base58(&bytes))
}

/// Derive the did:webvh SCID from either a placeholder skeleton or a realized
/// genesis entry.
///
/// A realized entry MUST NOT retain a literal `{SCID}` (`identity-did.md`
/// §3.4.4): a producer that substituted only its skeleton-owned members leaves
/// one behind, and that entry still re-derives its own SCID successfully, so
/// the residue is the only detector of the split.
pub fn derive_did_webvh_scid(raw_first: &Value) -> Result<String> {
    let scid = raw_first
        .pointer("/parameters/scid")
        .and_then(Value::as_str)
        .unwrap_or("{SCID}");
    if scid != "{SCID}"
        && arkret_signatures::webvh::skeleton::webvh_scid_placeholder_present(raw_first)
    {
        return Err(IdentityError::Protocol(
            "did:webvh entry retains a literal {SCID} placeholder after SCID substitution"
                .to_owned(),
        ));
    }
    derive_webvh_scid(scid, raw_first)
}

/// Compute the entry-hash component for a did:webvh log entry.
pub fn did_webvh_entry_hash(raw: &Value, previous_anchor: &str) -> Result<String> {
    let mut preimage = raw.clone();
    let object = preimage
        .as_object_mut()
        .ok_or_else(|| IdentityError::Protocol("did:webvh entry must be an object".to_owned()))?;
    object.remove("proof");
    object.insert(
        "versionId".to_owned(),
        Value::String(previous_anchor.to_owned()),
    );
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&preimage).map_err(|error| {
        IdentityError::Protocol(format!("did:webvh entry canonicalization failed: {error}"))
    })?;
    Ok(webvh_multihash_base58(&bytes))
}

/// Verify the `versionId`'s entry-hash component. `version_id` is
/// `<sequence>-<hash>`; `prev_anchor` is the predecessor `versionId` (or the
/// SCID for the first entry). The hash MUST equal the multihash of the
/// entry canonicalized with `versionId = prev_anchor` and `proof` removed.
pub(super) fn verify_webvh_entry_hash(
    version_id: &str,
    prev_anchor: &str,
    raw: &Value,
) -> Result<()> {
    let (_, declared_hash) = version_id.split_once('-').ok_or_else(|| {
        IdentityError::Protocol("did:webvh entry has malformed versionId".to_owned())
    })?;
    let mut preimage = raw.clone();
    if let Some(obj) = preimage.as_object_mut() {
        obj.remove("proof");
        obj.insert(
            "versionId".to_owned(),
            Value::String(prev_anchor.to_owned()),
        );
    }
    let bytes = arkret_canonical::canonical::canonical_json_bytes(&preimage).map_err(|e| {
        IdentityError::Protocol(format!("did:webvh entry canonicalization failed: {e}"))
    })?;
    let computed = webvh_multihash_base58(&bytes);
    if computed != declared_hash {
        return Err(IdentityError::Protocol(
            "did:webvh entry hash does not match versionId".to_owned(),
        ));
    }
    Ok(())
}

/// Verify one `eddsa-jcs-2022` Data Integrity proof over `raw_entry`.
///
/// The signing input is `SHA-256(JCS(proofConfig)) || SHA-256(JCS(doc))`,
/// where `proofConfig` is the proof object without `proofValue` and `doc`
/// is the entry without its `proof` field. `key_multibase` is the
/// `z6Mk…` Ed25519 public key the proof's `verificationMethod` names.
pub(super) fn verify_webvh_proof(
    raw_entry: &Value,
    proof: &Value,
    key_multibase: &str,
) -> Result<()> {
    if proof.get("type").and_then(Value::as_str) != Some("DataIntegrityProof")
        || proof.get("cryptosuite").and_then(Value::as_str) != Some("eddsa-jcs-2022")
        || proof.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod")
    {
        return Err(IdentityError::Protocol(
            "did:webvh proof must be an eddsa-jcs-2022 assertionMethod proof".to_owned(),
        ));
    }
    arkret_signatures::verify_eddsa_jcs_2022_proof(raw_entry, proof, key_multibase)
        .map_err(|error| IdentityError::Protocol(format!("did:webvh proof rejected: {error}")))
}

/// Verify every controller proof on one entry against its declared active
/// `updateKeys`.
pub fn verify_did_webvh_entry_controller_proofs(raw_entry: &Value) -> Result<()> {
    let parameters = raw_entry.get("parameters").ok_or_else(|| {
        IdentityError::Protocol("did:webvh entry is missing parameters".to_owned())
    })?;
    let active_keys = webvh_update_keys(parameters)?;
    if active_keys.is_empty() {
        return Err(IdentityError::Protocol(
            "did:webvh entry must explicitly declare updateKeys".to_owned(),
        ));
    }
    let proofs = raw_entry
        .get("proof")
        .and_then(Value::as_array)
        .filter(|proofs| !proofs.is_empty())
        .ok_or_else(|| {
            IdentityError::Protocol("did:webvh entry is missing its proof".to_owned())
        })?;
    if proofs.len() > active_keys.len() {
        return Err(IdentityError::Protocol(
            "more proofs than authorized keys".into(),
        ));
    }
    let mut methods = std::collections::BTreeSet::new();
    for proof in proofs {
        let verification_method = proof
            .get("verificationMethod")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                IdentityError::Protocol("did:webvh proof missing verificationMethod".to_owned())
            })?;
        let key = webvh_verification_method_key(verification_method);
        let exact_method = format!("did:key:{key}#{key}");
        if verification_method != exact_method
            || !active_keys.contains(&key)
            || !methods.insert(verification_method)
        {
            return Err(IdentityError::Protocol(
                "did:webvh proof verificationMethod is not an active canonical did:key".to_owned(),
            ));
        }
        verify_webvh_proof(raw_entry, proof, &key)?;
    }
    Ok(())
}

/// Extract a `verificationMethod`'s key portion. did:webvh uses
/// `did:key:z6Mk…#z6Mk…` form; both halves carry the same multibase key,
/// so we take the fragment when present and otherwise the method id.
pub(super) fn webvh_verification_method_key(vm: &str) -> String {
    let after_fragment = vm.rsplit('#').next().unwrap_or(vm);
    // Strip a leading `did:key:` if the key sits in the method id.
    after_fragment
        .strip_prefix("did:key:")
        .unwrap_or(after_fragment)
        .to_owned()
}

/// Read the `updateKeys` multibase strings from an entry's `parameters`.
pub(super) fn webvh_update_keys(parameters: &Value) -> Result<Vec<String>> {
    let Some(keys) = parameters.get("updateKeys") else {
        return Ok(Vec::new());
    };
    let array = keys.as_array().ok_or_else(|| {
        IdentityError::Protocol("did:webvh updateKeys is not an array".to_owned())
    })?;
    let mut out = Vec::with_capacity(array.len());
    for key in array {
        let s = key.as_str().ok_or_else(|| {
            IdentityError::Protocol("did:webvh updateKeys entry is not a string".to_owned())
        })?;
        arkret_canonical::decode_ed25519_multibase(s)
            .map_err(|e| IdentityError::Protocol(e.to_string()))?;
        out.push(s.to_owned());
    }
    Ok(out)
}

pub(super) fn webvh_next_key_hashes(parameters: &Value) -> Result<Vec<String>> {
    let Some(hashes) = parameters.get("nextKeyHashes") else {
        return Ok(Vec::new());
    };
    let hashes = hashes.as_array().ok_or_else(|| {
        IdentityError::Protocol("did:webvh nextKeyHashes is not an array".to_owned())
    })?;
    hashes
        .iter()
        .map(|hash| {
            let hash = hash.as_str().ok_or_else(|| {
                IdentityError::Protocol("did:webvh nextKeyHashes entry is not a string".to_owned())
            })?;
            let decoded = arkret_canonical::decode_base58btc(hash).map_err(|_| {
                IdentityError::Protocol("did:webvh nextKeyHashes entry is not base58btc".to_owned())
            })?;
            if decoded.len() != 34 || decoded[..2] != [0x12, 0x20] {
                return Err(IdentityError::Protocol(
                    "did:webvh nextKeyHashes entry is not a sha2-256 multihash".to_owned(),
                ));
            }
            if arkret_canonical::encode_base58btc(&decoded) != hash {
                return Err(IdentityError::Protocol(
                    "did:webvh nextKeyHashes entry is not canonical base58btc".to_owned(),
                ));
            }
            Ok(hash.to_owned())
        })
        .collect()
}
