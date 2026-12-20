//! Real detached signatures bind native control, the producer and the private policy_cut.
use arkret_identity::principal_control::{
    DirectIdentityControlPurpose, NativeIdentityControlKey,
    native_identity_control_key_from_verified_selection,
    verify_native_control_management_event_approval,
    verify_native_control_management_operation_approval,
};
use arkret_signatures::Ed25519DetachedJwsSigner;
use arkret_signatures::approval_signature::{
    ApprovalEventVerificationError, ManagementApprovalBinding, approval_signature_signing_bytes,
    management_creation_request_digest,
};
use arkret_wire::*;
use jiff::SignedDuration;
use serde_json::json;

fn native_approver() -> (Ed25519DetachedJwsSigner, Did, NativeIdentityControlKey) {
    let seed = [71; 32];
    let key_signer = Ed25519DetachedJwsSigner::from_seed(seed, "fixture");
    let public = key_signer.verifying_key();
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(public.as_bytes());
    let method = DidUrl::new(format!("did:key:{multibase}#{multibase}")).unwrap();
    let identity =
        Did::new("did:webvh:QmPa2Sq5krCJFV3c8hmoCxbV4C7XS3zzXV6EBYREriEkm9:principal.example")
            .unwrap();
    let control = native_identity_control_key_from_verified_selection(
        &identity,
        &project_did_to_core_id(&identity).unwrap(),
        &[multibase],
        &method,
        DirectIdentityControlPurpose::ApprovalSignature,
    )
    .unwrap();
    (
        Ed25519DetachedJwsSigner::from_seed(seed, method.as_str()),
        identity,
        control,
    )
}

fn sign(signature: &mut ApprovalSignature, signer: &Ed25519DetachedJwsSigner) {
    signature.proof.signature =
        signer.sign_raw_base64url(&approval_signature_signing_bytes(signature).unwrap());
}

#[test]
fn native_management_event_binds_actual_producer_and_never_borrows_controller() {
    let (signer, did, control) = native_approver();
    let at = arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap();
    let realm = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [3; 32],
    ));
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let station = DidCoreId::new("ak:did_core:web:station.example").unwrap();
    let controller = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
        station.clone(),
    ));
    let producer = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:agent.example").unwrap(),
        station,
    ));
    let mut event = test_support::raw_event_for_actor_at(
        "ak.member.state",
        scope.clone(),
        controller.clone(),
        json!({"member_actor_id":producer,"membership":"join"}),
        at,
    )
    .unwrap();
    event.executed_by = Some(producer.clone());
    event.event_id = event
        .derive_event_id_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let commit = StreamCommitId::from_digest([11; 32]);
    let binding = ManagementApprovalBinding {
        expected_commit_id: &commit,
        management_operation: ManagementOperation::Join,
        effective_scope: &scope,
        issued_at: at - SignedDuration::from_secs(1),
        expires_at: at + SignedDuration::from_secs(60),
        requester_actor_id: &controller,
        target_actor_id: Some(&producer),
    };
    let mut signature = ApprovalSignature {
        input: ApprovalSignatureInput {
            approval_context: ApprovalContext::Management {
                management_operation: ManagementOperation::Join,
                effective_scope: scope.clone(),
                expected_commit_id: commit.clone(),
                issued_at: binding.issued_at,
                expires_at: binding.expires_at,
            },
            approval_target: ApprovalTarget::Event {
                event_id: event.event_id.clone(),
            },
            request_canonical_digest: Hash::new(
                arkret_canonical::canonical_sha256(&event).unwrap(),
            )
            .unwrap(),
            operation: "ak.self.events.command.submit.v1".into(),
            action: CapabilityActionId::AgentJoin,
            realm_id: realm,
            initiating_actor_id: producer.clone(),
            approver_did: did,
            approved_at: at,
            nonce: "ABCDEFGHIJKLMNOPQRSTUV".into(),
        },
        proof: ApprovalSignatureProof {
            verification_method: control.method().clone(),
            signature: String::new(),
        },
    };
    sign(&mut signature, &signer);
    let verify = |candidate: &ApprovalSignature, policy_cut: &ManagementApprovalBinding<'_>| {
        verify_native_control_management_event_approval(
            &control,
            candidate,
            &event,
            "ak.self.events.command.submit.v1",
            CapabilityActionId::AgentJoin,
            at,
            policy_cut,
        )
    };
    verify(&signature, &binding).unwrap();
    let mut retired = serde_json::to_value(&signature).unwrap();
    let context = retired["input"]["approval_context"]
        .as_object_mut()
        .unwrap();
    context.remove("expected_commit_id");
    context.insert("request_id".into(), json!("retired"));
    assert!(serde_json::from_value::<ApprovalSignature>(retired).is_err());
    for seconds in [0, 86_401] {
        let mut outside = signature.clone();
        let ApprovalContext::Management {
            issued_at,
            expires_at,
            ..
        } = &mut outside.input.approval_context
        else {
            unreachable!()
        };
        *expires_at = *issued_at + SignedDuration::from_secs(seconds);
        assert!(outside.validate().is_err());
    }

    let mut wrong = signature.clone();
    wrong.input.initiating_actor_id = controller.clone();
    sign(&mut wrong, &signer);
    assert!(matches!(
        verify(&wrong, &binding),
        Err(ApprovalEventVerificationError::Binding)
    ));
    wrong = signature.clone();
    let replacement = if wrong.proof.signature.starts_with('A') {
        "B"
    } else {
        "A"
    };
    wrong.proof.signature.replace_range(..1, replacement);
    assert!(matches!(
        verify(&wrong, &binding),
        Err(ApprovalEventVerificationError::Signature)
    ));
    let wrong_commit = ManagementApprovalBinding {
        expected_commit_id: &StreamCommitId::from_digest([12; 32]),
        ..binding
    };
    assert!(matches!(
        verify(&signature, &wrong_commit),
        Err(ApprovalEventVerificationError::Binding)
    ));
    let approver = ActorId::account(AccountId::new(
        control.principal().clone(),
        DidCoreId::new("ak:did_core:web:elsewhere.example").unwrap(),
    ));
    let self_review = ManagementApprovalBinding {
        requester_actor_id: &approver,
        ..binding
    };
    assert!(matches!(
        verify(&signature, &self_review),
        Err(ApprovalEventVerificationError::Binding)
    ));
    let self_target = ManagementApprovalBinding {
        target_actor_id: Some(&approver),
        ..binding
    };
    assert!(matches!(
        verify(&signature, &self_target),
        Err(ApprovalEventVerificationError::Binding)
    ));
    let early_policy_cut = ManagementApprovalBinding {
        issued_at: at + SignedDuration::from_secs(1),
        ..binding
    };
    assert!(matches!(
        verify(&signature, &early_policy_cut),
        Err(ApprovalEventVerificationError::Binding)
    ));
    let mut substituted = signature.clone();
    substituted.input.approver_did = Did::new("did:web:substituted.example").unwrap();
    sign(&mut substituted, &signer);
    assert!(matches!(
        verify(&substituted, &binding),
        Err(ApprovalEventVerificationError::Binding)
    ));
}

#[test]
fn native_management_creation_omits_only_outer_evidence_and_binds_policy_cut() {
    let (signer, did, control) = native_approver();
    let at = arkret_canonical::Timestamp::from_parts(1_800_000_000, 0).unwrap();
    let realm = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [4; 32],
    ));
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let service = ActorId::service(DidCoreId::new("ak:did_core:web:service.example").unwrap());
    let body = json!({"authoring_request":{"digest":"candidate"},"managed_actor_bundle":{"public_key":"immutable","approval_signatures":"nested signed data"},"approval_signatures":[]});
    let digest = management_creation_request_digest(&body).unwrap();
    let commit = StreamCommitId::from_digest([11; 32]);
    let binding = ManagementApprovalBinding {
        expected_commit_id: &commit,
        management_operation: ManagementOperation::CreateBot,
        effective_scope: &scope,
        issued_at: at - SignedDuration::from_secs(1),
        expires_at: at + SignedDuration::from_secs(60),
        requester_actor_id: &service,
        target_actor_id: None,
    };
    let mut signature = ApprovalSignature {
        input: ApprovalSignatureInput {
            approval_context: ApprovalContext::Management {
                management_operation: ManagementOperation::CreateBot,
                effective_scope: scope.clone(),
                expected_commit_id: commit.clone(),
                issued_at: binding.issued_at,
                expires_at: binding.expires_at,
            },
            approval_target: ApprovalTarget::Operation {},
            request_canonical_digest: digest.clone(),
            operation: ServiceOperationId::SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1.into(),
            action: CapabilityActionId::AppletBotProvision,
            realm_id: realm,
            initiating_actor_id: service.clone(),
            approver_did: did,
            approved_at: at,
            nonce: "ABCDEFGHIJKLMNOPQRSTUW".into(),
        },
        proof: ApprovalSignatureProof {
            verification_method: control.method().clone(),
            signature: String::new(),
        },
    };
    sign(&mut signature, &signer);
    let verify = |candidate: &ApprovalSignature,
                  target: &Hash,
                  policy_cut: &ManagementApprovalBinding<'_>| {
        verify_native_control_management_operation_approval(
            &control,
            candidate,
            target,
            ServiceOperationId::SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1,
            CapabilityActionId::AppletBotProvision,
            &service,
            at,
            policy_cut,
        )
    };
    signature.validate().unwrap();
    verify(&signature, &digest, &binding).unwrap();
    let mut attached = body;
    attached["approval_signatures"] = json!([signature]);
    assert_eq!(
        management_creation_request_digest(&attached).unwrap(),
        digest
    );
    attached["managed_actor_bundle"]["approval_signatures"] = json!("changed nested data");
    let changed = management_creation_request_digest(&attached).unwrap();
    assert!(matches!(
        verify(&signature, &changed, &binding),
        Err(ApprovalEventVerificationError::Binding)
    ));
    let expired = ManagementApprovalBinding {
        expires_at: at,
        ..binding
    };
    assert!(matches!(
        verify(&signature, &digest, &expired),
        Err(ApprovalEventVerificationError::Binding)
    ));
    let mut wrong = signature.clone();
    wrong.input.operation = "ak.self.applet.ghost.command.provision.v1".into();
    sign(&mut wrong, &signer);
    assert!(matches!(
        verify(&wrong, &digest, &binding),
        Err(ApprovalEventVerificationError::Binding)
    ));
    wrong = signature.clone();
    wrong.proof.verification_method =
        DidUrl::new(format!("{}#wrong", did_to_key(&control))).unwrap();
    assert!(matches!(
        verify(&wrong, &digest, &binding),
        Err(ApprovalEventVerificationError::Binding)
    ));
}

fn did_to_key(control: &NativeIdentityControlKey) -> &str {
    control.method().as_str().split_once('#').unwrap().0
}
