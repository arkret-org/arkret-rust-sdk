// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/contract-registry.json
// Entries: http_signature_scenarios=5, freshness_profile=ak.http_signature.freshness.v1

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpSignatureScenario {
    ServiceToServiceV1,
    ClientSessionPopV1,
    AppletManagedDeviceV1,
    RealmActorDirectV1,
    PushGatewayDeliveryV1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpSignatureConditionalComponentDescriptor {
    pub component: &'static str,
    pub condition: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpSignatureScenarioDescriptor {
    pub scenario: HttpSignatureScenario,
    pub scenario_id: &'static str,
    pub extends: Option<HttpSignatureScenario>,
    pub additional_covered_components: &'static [&'static str],
    pub conditional_covered_components: &'static [HttpSignatureConditionalComponentDescriptor],
    pub operations: &'static [&'static str],
    pub required_headers: &'static [&'static str],
    pub freshness_profile_id: &'static str,
}

pub const HTTP_SIGNATURE_FRESHNESS_PROFILE_ID: &str = "ak.http_signature.freshness.v1";
pub const HTTP_SIGNATURE_MAX_LIFETIME_SECONDS: i64 = 300;
pub const HTTP_SIGNATURE_CREATED_SKEW_SECONDS: i64 = 30;
pub const HTTP_SIGNATURE_COMMON_COVERED_COMPONENTS: &[&str] =
    &["@method", "@target-uri", "@authority"];
pub const HTTP_SIGNATURE_REQUIRED_PARAMETERS: &[&str] =
    &["created", "expires", "keyid", "alg", "nonce"];

const SERVICE_TO_SERVICE_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "content-digest",
        condition: "the request carries a body",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "source-trust-domain",
        condition: "the transaction crosses trust domains, including ak.peer.mimi.key_material.exchange.request.v1",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "destination-trust-domain",
        condition: "the transaction crosses trust domains, including ak.peer.mimi.key_material.exchange.request.v1",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the operation or selected branch requires Idempotency-Key or the request carries it; including ak.peer.mimi.key_material.exchange.request.v1",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "provider-id",
        condition: "every MIMI POST including ak.open.mimi.identifier.read.lookup.v1",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "mimi-room-uri",
        condition: "MIMI strand update, strand notify, message submit or key material request",
    },
];
const CLIENT_SESSION_POP_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "content-digest",
        condition: "the request carries a body",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the request participates in business idempotency or business replay keying, excluding transport nonce checks",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "x-arkret-wait-for",
        condition: "the header is present on the request",
    },
];
const APPLET_MANAGED_DEVICE_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "content-digest",
        condition: "the request carries a body",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the operation or selected branch requires Idempotency-Key or the request carries it",
    },
];
const REALM_ACTOR_DIRECT_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "content-digest",
        condition: "the request carries a body",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the operation or selected branch requires Idempotency-Key or the request carries it",
    },
];
const PUSH_GATEWAY_DELIVERY_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "source-trust-domain",
        condition: "the transaction crosses trust domains",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "destination-trust-domain",
        condition: "the transaction crosses trust domains",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the operation requires Idempotency-Key or the request carries it",
    },
];

pub const HTTP_SIGNATURE_SCENARIOS: &[HttpSignatureScenarioDescriptor] = &[
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::ServiceToServiceV1,
        scenario_id: "ak.http_signature.scenario.service_to_service.v1",
        extends: None,
        additional_covered_components: &["source-service-id", "destination-service-id"],
        conditional_covered_components: SERVICE_TO_SERVICE_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Source-Service-ID",
            "Destination-Service-ID",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[
            "ak.edge.applet.actor.read.resolve.v1",
            "ak.edge.applet.authority_material.read.resolve.v1",
            "ak.edge.applet.configuration.command.execute.v1",
            "ak.edge.applet.ghost.read.resolve.v1",
            "ak.edge.applet.read.ping.v1",
            "ak.edge.applet.realm.read.resolve.v1",
            "ak.edge.applet.third_party_location.read.resolve.v1",
            "ak.edge.applet.transaction.command.submit.v1",
            "ak.edge.capture_blob.command.upload.v1",
            "ak.find.directory.realm.read.resolve.v1",
            "ak.find.directory.realm.read.search.v1",
            "ak.open.mimi.identifier.read.lookup.v1",
            "ak.peer.account_status.command.submit.v1",
            "ak.peer.account_status.read.resolve.v1",
            "ak.peer.agent.action_request.command.settle.v1",
            "ak.peer.applet.configuration.command.submit.v1",
            "ak.peer.call.invitation.command.relay.v1",
            "ak.peer.call.invitation_admission.read.resolve.v1",
            "ak.peer.call.media_token.exchange.issue.v1",
            "ak.peer.committed_event.read.scan.v1",
            "ak.peer.consent.command.proxy.v1",
            "ak.peer.consent.command.request.v1",
            "ak.peer.consent.effect.command.publish.v1",
            "ak.peer.consent.read.current.v1",
            "ak.peer.contact.command.submit.v1",
            "ak.peer.current_state.read.exact.v1",
            "ak.peer.erasure_receipt.command.submit.v1",
            "ak.peer.erasure_receipt.resource.get.v1",
            "ak.peer.events.command.submit.v1",
            "ak.peer.invites.command.submit.v1",
            "ak.peer.keys.keypackage_claim.read.resolve.v1",
            "ak.peer.keys.keypackages.command.claim.v1",
            "ak.peer.keys.read.lookup.v1",
            "ak.peer.mimi.consent.command.request.v1",
            "ak.peer.mimi.consent.command.update.v1",
            "ak.peer.mimi.key_material.exchange.request.v1",
            "ak.peer.mimi.media.command.proxy_download.v1",
            "ak.peer.mimi.message.command.submit.v1",
            "ak.peer.mimi.strand.command.notify.v1",
            "ak.peer.mimi.strand.command.update.v1",
            "ak.peer.mls.claim_finality.read.resolve.v1",
            "ak.peer.mls.join_finality.read.resolve.v1",
            "ak.peer.mls.group_state_material.read.resolve.v1",
            "ak.peer.mls.first_leaf.command.reconcile.v1",
            "ak.peer.mls.recovery_scope.command.reconcile.v1",
            "ak.peer.mls.removal_target.read.resolve.v1",
            "ak.peer.mls.roster_authority.read.resolve.v1",
            "ak.peer.realm_actor.material.read.resolve.v1",
            "ak.peer.realm_authority.command.handoff.v1",
            "ak.peer.realm_join.read.bootstrap.v1",
            "ak.peer.realm_join.read.preview.v1",
            "ak.peer.signal.command.relay.v1",
            "ak.root.identity.did_operation.command.submit.v1",
            "ak.root.identity.document.read.resolve.v1",
            "ak.root.identity.log.read.list.v1",
            "ak.root.identity.organization_registration.command.ensure.v1",
            "ak.root.identity.organization_registration.command.prepare.v1",
            "ak.root.identity.organization_registration.command.revoke.v1",
            "ak.root.identity.organization_registration.resource.get.v1",
            "ak.root.identity.read.resolve.v1",
            "ak.root.identity.receipt.read.list.v1",
            "ak.root.identity.service_registration.command.ensure.v1",
            "ak.root.identity.service_registration.read.resolve.v1",
            "ak.self.blob.resource.get.v1",
            "ak.self.blob.resource.head.v1",
            "ak.self.committed_event.resource.get.v1",
            "ak.self.committed_event.stream.subscribe.v1",
            "ak.self.current_state.read.exact.v1",
            "ak.self.events.command.submit.v1",
            "ak.self.keys.backup.command.unlock.v1",
            "ak.self.keys.backup.read.list.v1",
            "ak.self.keys.backup.unlock_challenge.command.issue.v1",
            "ak.self.keys.keypackages.command.claim.v1",
            "ak.self.keys.keypackages.command.consume.v1",
            "ak.self.realm_actor.material.read.resolve.v1",
            "ak.self.realm_state_snapshot.head.read.resolve.v1",
            "ak.self.realm_state_snapshot.resource.get.v1",
            "ak.self.security_transaction.resource.get.v1",
        ],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::ClientSessionPopV1,
        scenario_id: "ak.http_signature.scenario.client_session_pop.v1",
        extends: None,
        additional_covered_components: &["authorization"],
        conditional_covered_components: CLIENT_SESSION_POP_V1_CONDITIONAL_COMPONENTS,
        required_headers: &["Signature", "Signature-Input", "Authorization"],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::AppletManagedDeviceV1,
        scenario_id: "ak.http_signature.scenario.applet_managed_device.v1",
        extends: None,
        additional_covered_components: &["arkret-managed-device", "destination-service-id"],
        conditional_covered_components: APPLET_MANAGED_DEVICE_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Arkret-Managed-Device",
            "Destination-Service-ID",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[
            "ak.self.blob.command.presign.v1",
            "ak.self.blob.resource.get.v1",
            "ak.self.blob.resource.head.v1",
            "ak.self.blob.command.upload.v1",
            "ak.self.committed_event.read.scan.v1",
            "ak.self.committed_event.resource.get.v1",
            "ak.self.committed_event.stream.subscribe.v1",
            "ak.self.current_state.read.exact.v1",
            "ak.self.device_messages.command.ack.v1",
            "ak.self.device_messages.read.list.v1",
            "ak.self.events.command.submit.v1",
            "ak.self.keys.backup.unlock_challenge.command.issue.v1",
            "ak.self.keys.backup.command.unlock.v1",
            "ak.self.keys.backup.read.list.v1",
            "ak.self.keys.backup.resource.replace.v1",
            "ak.self.keys.keypackages.command.claim.v1",
            "ak.self.keys.keypackages.command.consume.v1",
            "ak.self.keys.keypackages.command.revoke.v1",
            "ak.self.keys.keypackage_claim.read.resolve.v1",
            "ak.self.keys.keypackage_disposal.read.resolve.v1",
            "ak.self.keys.keypackages.command.upload.v1",
            "ak.self.mls.group_state_material.read.resolve.v1",
            "ak.self.mls.removal_target.read.resolve.v1",
            "ak.self.mls.roster_authority.read.resolve.v1",
            "ak.self.realm_actor.material.read.resolve.v1",
            "ak.self.realm_state_snapshot.resource.get.v1",
            "ak.self.realm_state_snapshot.head.read.resolve.v1",
            "ak.self.signer_keys.read.resolve.v1",
        ],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::RealmActorDirectV1,
        scenario_id: "ak.http_signature.scenario.realm_actor_direct.v1",
        extends: None,
        additional_covered_components: &["arkret-realm-actor-control", "destination-service-id"],
        conditional_covered_components: REALM_ACTOR_DIRECT_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Arkret-Realm-Actor-Control",
            "Destination-Service-ID",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[
            "ak.self.events.command.submit.v1",
            "ak.self.realm_actor.material.read.resolve.v1",
        ],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::PushGatewayDeliveryV1,
        scenario_id: "ak.http_signature.scenario.push_gateway_delivery.v1",
        extends: None,
        additional_covered_components: &[
            "source-service-id",
            "destination-service-id",
            "content-digest",
        ],
        conditional_covered_components: PUSH_GATEWAY_DELIVERY_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Source-Service-ID",
            "Destination-Service-ID",
            "Content-Digest",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[
            "ak.edge.push.registration.command.apply.v1",
            "ak.edge.push.command.notify.v1",
        ],
    },
];

pub const fn http_signature_scenario_descriptor(
    scenario: HttpSignatureScenario,
) -> &'static HttpSignatureScenarioDescriptor {
    &HTTP_SIGNATURE_SCENARIOS[scenario as usize]
}
