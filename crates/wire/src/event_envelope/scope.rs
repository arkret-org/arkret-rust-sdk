use super::*;

/// External protocol token shared by Ghost registration and signed business Events.
#[must_use]
pub fn valid_ghost_protocol(value: &str) -> bool {
    let mut bytes = value.bytes();
    value.len() <= 64
        && bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_.-".contains(&byte)
        })
}

impl Event {
    /// Private Realm genesis is excluded from ordinary replication.
    pub fn is_sidecar_genesis(&self) -> bool {
        self.kind == EventKind::RealmCreate
            && self
                .payload
                .get("object")
                .and_then(|v| v.get("purpose"))
                .and_then(Value::as_str)
                == Some("sidecar")
    }

    /// Actor whose key signed the producer proof.
    #[must_use]
    pub fn actual_signer(&self) -> &ActorId {
        self.executed_by.as_ref().unwrap_or(&self.actor_id)
    }

    /// Returns the declared gateway for a well-shaped Ghost business envelope.
    /// Installation, channel, Device and grant evidence are checked separately.
    #[must_use]
    pub fn ghost_gateway(&self) -> Option<&ActorId> {
        let ghost = self.actor_id.as_realm_ghost_id()?;
        let gateway = self.executed_by.as_ref()?;
        let source = self.external_ref.as_ref()?;
        let field = |name: &str| source.get(name).and_then(Value::as_str);
        let identifier =
            |value: &str| crate::validate_bounded_non_typed_identifier(value, 256).is_ok();
        (gateway.as_realm_actor_id()?.realm_id == ghost.realm_id
            && matches!(&self.scope_ref, ScopeRef::Realm { realm_id } if realm_id == &ghost.realm_id)
            && self.applet_id.is_some()
            && self.authorization_ref.is_some()
            && field("protocol").is_some_and(valid_ghost_protocol)
            && field("external_instance_id").is_some_and(identifier)
            && field("external_location_id").is_some_and(identifier)
            && source.keys().all(|k| matches!(k.as_str(),
                "protocol" | "external_instance_id" | "external_location_id" | "external_event_id"))
            && source.get("external_event_id").is_none_or(|id| id.as_str().is_some_and(|s| !s.is_empty() && !s.starts_with("ak:")))
            && matches!(self.kind, EventKind::MessageCreate | EventKind::MessageRedact
                | EventKind::MessageRevise | EventKind::ReactionAdd | EventKind::ReactionRemove))
            .then_some(gateway)
    }

    /// Resolve the Account Device shape of this Event, if any; no role authority is inferred.
    ///
    /// Returns `Ok(None)` for Service, Agent and other non-device signers. A
    /// missing producer proof or an `ak:device:` fragment that is not a
    /// canonical device id is a `schema_violation`.
    pub fn account_device_producer(&self) -> Result<Option<AccountDeviceProducer>> {
        let proof = self
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "Event must carry producer_proof".to_owned(),
            })?;
        let Some(account_id) = self.actual_signer().as_account_id() else {
            return Ok(None);
        };
        let Some((_, fragment)) = proof.verification_method.as_str().split_once('#') else {
            return Ok(None);
        };
        if !fragment.starts_with(ACCOUNT_DEVICE_METHOD_FRAGMENT_PREFIX) {
            return Ok(None);
        }
        let device_id = arkret_identifiers::DeviceId::new(fragment.to_owned()).map_err(|_| {
            WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "producer proof device fragment is not a canonical device id".to_owned(),
            }
        })?;
        Ok(Some(AccountDeviceProducer {
            account_id: account_id.clone(),
            device_id,
        }))
    }

    /// Key-free producer-proof self-consistency (`federation.md` §3, item 1 of
    /// the non-governance receiver rule).
    ///
    /// Checks, without resolving any signing key:
    ///
    /// 1. `producer_proof.event_digest` equals the digest of the exact canonical Event bytes under
    ///    the trusted Realm `digest_suite` (`signature_invalid`);
    /// 2. the bare DID of `verification_method`, projected through the registered method adapter,
    ///    equals the principal of the actual signer — `executed_by` when present, else `actor_id`
    ///    (`signature_invalid`);
    /// 3. an `ak:device:` fragment on an Account signer is exactly a complete canonical `device_id`
    ///    (`signature_invalid`).
    ///
    /// A missing proof or a method without a DID URL fragment is a
    /// `schema_violation`. Returns the Account Device producer shape when there is one,
    /// so a receiver hosting that Account can still verify the key against its
    /// own device authorization. Events admitted through the
    /// `registration_anchor` variant are out of scope: their closed verifier
    /// owns the method binding. Pinned by
    /// `ak.vector.federation.non_governance_receiver_trusts_governance_commit.v1`.
    pub fn verify_producer_proof_self_consistency(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<Option<AccountDeviceProducer>> {
        let rejected = |code, message: &str| WireError::ProtocolCode {
            code,
            message: message.to_owned(),
        };
        let proof = self.producer_proof.as_ref().ok_or_else(|| {
            rejected(
                crate::ErrorCode::SchemaViolation,
                "Event must carry producer_proof",
            )
        })?;
        let _ = self.event_digest_with_digest_suite(digest_suite)?;
        proof.validate()?;
        let (controller, fragment) = proof
            .verification_method
            .as_str()
            .split_once('#')
            .filter(|(_, fragment)| !fragment.is_empty())
            .and_then(|(did, fragment)| Some((Did::new(did.to_owned()).ok()?, fragment)))
            .ok_or_else(|| {
                rejected(
                    crate::ErrorCode::SchemaViolation,
                    "producer proof verification_method is not a DID URL with a fragment",
                )
            })?;
        let signer = self.actual_signer();
        if let Some(bot) = signer.as_realm_actor_id() {
            // Only a shape check. The verifier must resolve this exact endpoint
            // from the accepted Bot roster or a Commit-bound historical fact.
            if !matches!(&self.scope_ref,ScopeRef::Realm{realm_id} if realm_id==&bot.realm_id)
                || self.applet_id.is_none()
                || self.authorization_ref.is_none()
                || (self.executed_by.is_some() && self.ghost_gateway().is_none())
                || controller
                    .as_str()
                    .strip_prefix("did:key:")
                    .and_then(|key| arkret_canonical::decode_ed25519_multibase(key).ok())
                    .is_none()
                || arkret_identifiers::DeviceId::new(fragment.to_owned()).is_err()
            {
                return Err(rejected(
                    crate::ErrorCode::SignatureInvalid,
                    "invalid Bot endpoint proof binding",
                ));
            }
            return Ok(None);
        }
        if signer.signing_principal_id().is_none()
            || project_did_to_core_id(&controller).ok().as_ref() != signer.signing_principal_id()
        {
            return Err(rejected(
                crate::ErrorCode::SignatureInvalid,
                "producer proof verification_method is not controlled by the actual signer",
            ));
        }
        if signer.as_account_id().is_some()
            && fragment.starts_with(ACCOUNT_DEVICE_METHOD_FRAGMENT_PREFIX)
            && arkret_identifiers::DeviceId::new(fragment.to_owned()).is_err()
        {
            return Err(rejected(
                crate::ErrorCode::SignatureInvalid,
                "producer proof device fragment is not a complete device_id",
            ));
        }
        self.account_device_producer()
    }
}

impl Event {
    pub const SCHEMA: &'static str = SchemaId::EVENT_V1;
    /// Deserialize an inbound Event Envelope after canonical JSON ingress
    /// checks (NFC strings, duplicate keys, number profile).
    pub fn from_canonical_json_slice(bytes: &[u8]) -> Result<Self> {
        Ok(canonical::from_canonical_json_slice(bytes)?)
    }

    /// Reconstruct the Event represented by canonical digest-payload
    /// bytes returned by a protocol prepare operation.
    ///
    /// Prepare drafts intentionally omit fields outside the producer-signed
    /// transcript. This constructor is the only SDK path that restores those
    /// fields before a caller attaches the producer proof, so downstream clients never need
    /// to patch JSON objects themselves.
    pub fn from_digest_payload_bytes(
        bytes: &[u8],
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<Self> {
        let mut value: Value = serde_json::from_slice(bytes)?;
        let object = value.as_object_mut().ok_or_else(|| {
            WireError::Protocol("Event digest payload must be a JSON object".to_owned())
        })?;
        for forbidden in ["event_id", "producer_proof"] {
            if object.contains_key(forbidden) {
                return Err(WireError::Protocol(format!(
                    "Event digest payload must omit {forbidden}"
                )));
            }
        }
        // `event_id` is not in the preimage either — section 4.0 derives it
        // *from* this digest — so it cannot be read off these bytes. Reconstruct
        // it the only way there is: seed the parse with a placeholder, then
        // stamp the derived value. This is what makes the round-trip total.
        object.insert(
            "event_id".to_owned(),
            Value::String(PLACEHOLDER_EVENT_ID.to_owned()),
        );
        let mut event: Self = serde_json::from_value(value)?;
        event.event_id = event.derive_event_id_with_digest_suite(digest_suite)?;
        let canonical = arkret_canonical::canonical_json_bytes(&event.digest_payload()?)?;
        if canonical != bytes {
            return Err(WireError::Protocol(
                "Event digest payload bytes are not canonical".to_owned(),
            ));
        }
        Ok(event)
    }

    pub fn digest_payload(&self) -> Result<Value> {
        event_digest_preimage(&serde_json::to_value(self)?)
    }

    /// Refresh the content-bound Event id after authoring has finished.
    ///
    /// Producers call this after the closed business payload and optional
    /// semantic references are final. Authority ordering is not part of an
    /// Event and is assigned later by the current governance Station.
    /// Refresh the content-bound identity under the trusted Realm digest suite.
    pub fn refresh_content_bound_identity_with_digest_suite(
        &mut self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.event_id = self.derive_event_id_with_digest_suite(digest_suite)?;
        Ok(())
    }

    /// Derive this Event's `event_id` under the fixed v1 content-address suite.
    pub fn derive_event_id_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<EventId> {
        let digest = self.event_digest_with_digest_suite(digest_suite)?;
        let hex = digest
            .split_once(':')
            .map(|(_, rest)| rest)
            .ok_or_else(|| {
                WireError::Protocol("event digest must carry a suite prefix".to_owned())
            })?;
        if hex.len() != 64 {
            return Err(WireError::Protocol(
                "Event ID format requires a 32-octet event digest".to_owned(),
            ));
        }
        let octets = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
            .collect::<std::result::Result<Vec<u8>, _>>()
            .map_err(|_| WireError::Protocol("event digest is not lowercase hex".to_owned()))?;
        let digest_bytes: [u8; 32] = octets.try_into().map_err(|_| {
            WireError::Protocol("Event ID format requires a 32-octet event digest".to_owned())
        })?;
        Ok(EventId::from_digest(digest_suite, digest_bytes))
    }

    /// Re-derive the id under the trusted Realm digest suite and compare it with
    /// the carried value.
    ///
    /// `encoding.md` §6 makes the *order* a security property: a receiver MUST
    /// run this before using `event_id` for deduplication, indexing, routing,
    /// idempotency or authorization. Skipping it lets a caller-chosen identity
    /// enter those paths without proving its complete digest binding.
    pub fn verify_event_id_matches_content_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        let derived = self.derive_event_id_with_digest_suite(digest_suite)?;
        if derived == self.event_id {
            Ok(())
        } else {
            Err(WireError::Protocol(
                "event_id_digest_mismatch: carried event_id does not equal the value re-derived                  from this Event's own canonical content"
                    .to_owned(),
            ))
        }
    }

    /// Compute the Event digest with the fixed v1 content-address suite.
    ///
    /// The caller supplies the selected suite, which must be SHA-256 for an
    /// Event even when other digest domains support another active suite.
    pub fn event_digest_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<String> {
        if digest_suite != arkret_canonical::DigestSuite::Sha256 {
            return Err(WireError::Protocol(
                "unsupported_digest_algorithm: Event digest suite must be sha256".to_owned(),
            ));
        }
        let bytes = canonical::canonical_json_bytes(&self.digest_payload()?)?;
        Ok(canonical::digest(digest_suite, &bytes))
    }

    /// Structural (payload-agnostic) submit gate.
    ///
    /// Covers every wire-level check that does not need a schema registry:
    /// applet provenance invariants, proof
    /// presence and scope/provenance invariants.
    /// It deliberately does NOT run event-payload schema validation — the
    /// submit gate for callers is `arkret_event_draft::validate_event_for_submit`,
    /// which layers registry-backed schema validation on top of this check.
    /// Keeping schema validation out of this crate (and out of the
    /// deserialization path) is what prevents an arkret-schema dependency
    /// cycle; do not reintroduce it here.
    pub fn validate_for_submit_structural(&self) -> Result<()> {
        self.validate_structural()?;
        validate_event_envelope_byte_len(canonical::canonical_json_bytes(self)?.len())
    }

    /// Validate the wire-level shape of a federated Event.
    ///
    /// Federation preserves the same sole producer proof. Receiver-local
    /// admission receipts are transport state and never mutate Event bytes.
    pub fn validate_for_federation_structural(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        self.validate_for_submit_structural()?;
        self.validate_proof_bindings_with_digest_suite(digest_suite)
    }

    /// Shape of an already-accepted Event carried as evidence rather than as a
    /// submission, without the admission-binding digest step.
    ///
    /// The container-level pass owns the exact single producer-proof shape;
    /// recomputing its binding digest belongs to the next verification step.
    pub fn validate_for_accepted_structural(&self) -> Result<()> {
        self.validate_structural()
    }

    /// Validate an original Event carried by one of the five Contact source
    /// receipts. This is only a structural gate: callers must first authenticate
    /// the source projection and must independently verify the producer JWS with
    /// its exact projected key. It grants no generic Event admission exception.
    pub fn validate_for_contact_history_structural(&self) -> Result<()> {
        if !matches!(
            self.kind,
            EventKind::ContactRequested
                | EventKind::ContactAccepted
                | EventKind::ContactRejected
                | EventKind::ContactScopeUpdate
                | EventKind::ContactTombstone
        ) {
            return Err(WireError::Protocol(
                "Contact source projection requires an original Contact Event".into(),
            ));
        }
        self.validate_structural()
    }

    /// Local wire shape only. This does not classify a subject as Org or
    /// verify authority, producer signatures, current evidence or the schema.
    pub(super) fn validate_principal_control_genesis_shape(&self) -> Result<()> {
        if self.kind == EventKind::RealmCreate
            && self
                .payload
                .get("object")
                .and_then(|object| object.get("purpose"))
                .and_then(Value::as_str)
                == Some("principal_control")
        {
            let descriptor = self
                .payload
                .get("object")
                .and_then(|object| object.get("founding_device_descriptor"));
            let valid = match (self.executed_by.is_some(), self.authorization_ref.is_some()) {
                (false, false) => descriptor.is_some_and(Value::is_object),
                (true, true) => descriptor.is_none(),
                _ => false,
            };
            if !valid {
                return Err(WireError::Protocol(
                    "principal_control genesis requires a descriptor only for the Human unit and a complete descriptor-free executor pair for Organization".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn realm_id(&self) -> Option<RealmId> {
        match self.scope_ref {
            ScopeRef::RealmGenesis if self.kind == EventKind::RealmCreate => {
                Some(derive_genesis_realm_id(&self.event_id))
            }
            _ => self.scope_ref.realm_id().cloned(),
        }
    }

    pub fn require_realm_id(&self) -> Result<RealmId> {
        self.realm_id()
            .ok_or_else(|| WireError::Protocol("expected a Realm Event".into()))
    }

    pub fn stream_ref(&self) -> Result<crate::StreamRef> {
        self.validate_genesis_scope()?;
        crate::StreamRef::from_scope(&self.scope_ref, self.realm_id())
    }

    pub(super) fn validate_genesis_scope(&self) -> Result<()> {
        if let ScopeRef::Call { parent_scope, .. } = &self.scope_ref {
            parent_scope.validate_chat()?;
            if !matches!(self.kind, EventKind::MlsGenesis | EventKind::MlsCommit) {
                return Err(WireError::Protocol(
                    "Call scope requires an MLS handshake Event".into(),
                ));
            }
        }
        if (self.kind == EventKind::RealmCreate) != (self.scope_ref == ScopeRef::RealmGenesis) {
            return Err(WireError::Protocol(
                "creation kind and genesis scope must agree".into(),
            ));
        }
        Ok(())
    }

    /// Validate the kind and its scope before deriving a content identity.
    pub fn validate_payload_scope(&self) -> Result<()> {
        if matches!(
            self.kind,
            EventKind::CallCreate | EventKind::CallState | EventKind::CallRecordingStart
        ) && !matches!(self.scope_ref, ScopeRef::Realm { .. })
        {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "Call requires an ordinary Realm scope".into(),
            });
        }
        self.validate_genesis_scope()?;
        if self.kind == EventKind::MessageRevise {
            let invalid = || WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "message revision requires signed Realm creation facts".into(),
            };
            if !matches!(self.scope_ref, ScopeRef::Realm { .. }) {
                return Err(invalid());
            }
            let context = self.payload.get("creation_context").ok_or_else(invalid)?;
            let facts = serde_json::from_value::<crate::MessageCreationContext>(context.clone())
                .map_err(|_| invalid())?;
            facts.created_by.validate()?;
        }
        if matches!(
            self.kind,
            EventKind::MessageCreate | EventKind::MessageRevise
        ) && self
            .payload
            .get("metadata")
            .is_some_and(|metadata| metadata.get("sidecar_exchange_binding").is_some())
        {
            return Err(WireError::ProtocolCode {
                code: crate::ErrorCode::SchemaViolation,
                message: "A Sidecar exchange binding requires authenticated encrypted metadata"
                    .into(),
            });
        }
        Ok(())
    }

    pub(super) fn validate_structural(&self) -> Result<()> {
        self.validate_payload_scope()?;
        if self.kind == EventKind::RealmCreate {
            self.validate_principal_control_genesis_shape()?;
        }
        validate_semantic_ref_count(self.semantic_refs.len())?;
        self.validate_applet_provenance_invariants()
            .map_err(WireError::Protocol)?;
        if self.kind == EventKind::CallRecordingStart {
            let service = self
                .payload
                .get("capture_producer")
                .and_then(|v| v["kind"].as_str())
                == Some("media_service");
            if (service
                && (self.authorization_ref.is_none() || self.scope_ref.as_realm_scope().is_none()))
                || (!service
                    && (!matches!(self.actor_id, ActorId::Account { .. })
                        || self.executed_by.is_some()))
            {
                return Err(WireError::Protocol(
                    "invalid capture producer authority".into(),
                ));
            }
        }
        let Some(producer) = self.producer_proof.as_ref() else {
            return Err(WireError::Protocol(
                "Event must carry producer_proof".to_owned(),
            ));
        };
        producer.validate()?;
        Ok(())
    }

    /// Enforce the signed-Applet-provenance invariants from
    /// `event-envelope.schema.json`: Applet business writes cite their grant;
    /// the closed Realm control and recovery branches use independent authority.
    pub(super) fn validate_applet_provenance_invariants(&self) -> std::result::Result<(), String> {
        if self
            .executed_by
            .as_ref()
            .is_some_and(|actor| actor.as_realm_ghost_id().is_some())
        {
            return Err("keyless Ghost cannot execute an Event".to_owned());
        }
        if self.actor_id.as_realm_ghost_id().is_some() && self.ghost_gateway().is_none() {
            return Err("Ghost business requires a same-Realm gateway, Applet, authorization and signed channel".to_owned());
        }
        if self.external_ref.is_some() && self.applet_id.is_none() {
            return Err(
                "event external_ref requires a signed applet_id (event-envelope allOf)".to_owned(),
            );
        }
        if let Some(source) = &self.external_ref {
            if source.is_empty() {
                return Err("event external_ref must not be empty".to_owned());
            }
            for (key, val) in source {
                let valid_member = match key.as_str() {
                    "protocol" => val.as_str().is_some_and(valid_ghost_protocol),
                    "external_instance_id"
                    | "external_location_id"
                    | "external_event_id"
                    | "external_id" => val.as_str().is_some_and(|s| {
                        crate::validate_bounded_non_typed_identifier(s, 256).is_ok()
                    }),
                    "uri" => val
                        .as_str()
                        .is_some_and(|s| !s.is_empty() && s.len() <= 2048 && s.contains(':')),
                    "schema" => val
                        .as_str()
                        .is_some_and(|s| !s.is_empty() && s.len() <= 256),
                    _ => false,
                };
                if !valid_member {
                    return Err(format!(
                        "event external_ref carries undeclared or invalid member `{key}`"
                    ));
                }
            }
        }
        if self.kind == EventKind::StrandCreate
            && let Some(source) = &self.external_ref
        {
            let field = |name: &str| source.get(name).and_then(Value::as_str);
            if source.len() != 3
                || !field("protocol").is_some_and(valid_ghost_protocol)
                || !["external_instance_id", "external_location_id"]
                    .iter()
                    .all(|name| {
                        field(name).is_some_and(|value| {
                            crate::validate_bounded_non_typed_identifier(value, 256).is_ok()
                        })
                    })
            {
                return Err(
                    "Portal Strand requires exactly protocol, external_instance_id and external_location_id".into(),
                );
            }
        }
        let private_control = matches!(self.scope_ref, ScopeRef::RealmControl { .. })
            && matches!(self.actor_id, ActorId::Service { .. })
            && matches!(
                self.kind,
                EventKind::RealmActorUpdate | EventKind::RealmActorStatusSet
            );
        if matches!(
            self.kind,
            EventKind::RealmActorCreate
                | EventKind::RealmActorUpdate
                | EventKind::RealmActorStatusSet
        ) {
            let governance = self.kind == EventKind::RealmActorStatusSet
                && self.payload.get("gate").and_then(Value::as_str) == Some("governance");
            if !matches!(self.scope_ref, ScopeRef::RealmControl { .. })
                || self.applet_id.is_none()
                || self.executed_by.is_some()
                || !(if governance {
                    matches!(self.actor_id, ActorId::Account { .. })
                } else {
                    matches!(self.actor_id, ActorId::Service { .. })
                })
            {
                return Err("invalid Realm Bot lifecycle authority".into());
            }
        }
        if self.applet_id.is_some() && private_control {
            if self.authorization_ref.is_some() || self.executed_by.is_some() {
                return Err(
                    "Service control Events forbid business authorization_ref and executed_by"
                        .into(),
                );
            }
        } else if self.applet_id.is_some() && self.authorization_ref.is_none() {
            return Err(
                "event applet_id requires authorization_ref (event-envelope allOf)".to_owned(),
            );
        }
        Ok(())
    }

    /// Validate proof bindings with the trusted Realm digest suite.
    pub fn validate_proof_bindings_with_digest_suite(
        &self,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        let _expected_hash = Hash::new(self.event_digest_with_digest_suite(digest_suite)?)?;
        let proof = self
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::Protocol("Event must carry producer_proof".to_owned()))?;
        proof.validate()?;
        Ok(())
    }

    pub fn validate_proof_bindings_with_context_and_digest_suite(
        &self,
        domain: Option<String>,
        audience: Option<Audience>,
        requirements: ProofBindingRequirements,
        digest_suite: arkret_canonical::DigestSuite,
    ) -> Result<()> {
        let expected_hash = Hash::new(self.event_digest_with_digest_suite(digest_suite)?)?;
        let proof = self
            .producer_proof
            .as_ref()
            .ok_or_else(|| WireError::Protocol("Event must carry producer_proof".to_owned()))?;
        let expected = SignatureBindingPayload {
            payload_digest: expected_hash,
            actor_id: self.actor_id.clone(),
            verification_method: proof.verification_method.clone(),
            created_at: proof.created_at,
            domain,
            audience,
        };
        proof.validate_binding_with_requirements(&expected, requirements)?;
        Ok(())
    }

    /// Construct an Event in the given signed security scope.
    ///
    /// `realm_id` is taken from `scope_ref` so the envelope cannot be built
    /// with a Realm that disagrees with its own signed scope.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new(
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
    ) -> Result<Self> {
        Self::new_at(kind, scope_ref, actor_id, payload, Timestamp::now())
    }

    /// Construct an Event at a caller-supplied instant.
    ///
    /// The instant is truncated to the fixed millisecond precision required by
    /// the Event wire profile before it is stored on the typed envelope. This
    /// is the deterministic authoring entry point for callers that need an
    /// object timestamp and its containing Event to share one exact instant.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_at(
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
        created_at: Timestamp,
    ) -> Result<Self> {
        Self::new_with_derived_id_at(kind, scope_ref, actor_id, payload, created_at)
    }

    /// Construct an Event whose `event_id` is derived from its own content.
    ///
    /// This is the only authoring entry point for ordinary Events: the id is
    /// not a caller choice (`encoding.md` §4.0). It builds the envelope with a
    /// placeholder id, computes the digest over the preimage — which excludes
    /// `event_id` — and then stamps the derived id.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn new_with_derived_id_at(
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
        created_at: Timestamp,
    ) -> Result<Self> {
        // The placeholder never enters the digest preimage, so any valid id
        // works here; it is overwritten before the Event is observable.
        let placeholder = EventId::new(PLACEHOLDER_EVENT_ID)
            .expect("placeholder id is a canonical content-bound shape");
        let mut event =
            Self::new_unstamped_at(placeholder, kind, scope_ref, actor_id, payload, created_at)?;
        event.event_id =
            event.derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?;
        Ok(event)
    }

    /// Internal first pass used only while deriving the content-bound id.
    /// No public API may expose an Event with this placeholder identity.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn new_unstamped_at(
        event_id: EventId,
        kind: impl Into<String>,
        scope_ref: ScopeRef,
        actor_id: ActorId,
        payload: Value,
        created_at: Timestamp,
    ) -> Result<Self> {
        let Value::Object(payload) = payload else {
            return Err(WireError::Protocol(
                "event payload must be a JSON object".to_owned(),
            ));
        };
        let kind = EventKind::from_wire(&kind.into());
        let event = Self {
            event_id,
            kind,
            scope_ref,
            actor_id,
            created_at: canonical::normalize_timestamp_canonical(created_at),
            semantic_refs: Vec::new(),
            payload: payload.into_iter().collect(),
            executed_by: None,
            authorization_ref: None,
            applet_id: None,
            external_ref: None,
            producer_proof: None,
        };
        event.validate_payload_scope()?;
        Ok(event)
    }
}
