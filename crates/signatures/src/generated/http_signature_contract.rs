// @generated; do not edit by hand.
// Generator: tools/spec-codegen
// Input: registry/contract-registry.json
// Entries: http_signature_scenarios=9, freshness_profile=ak.http_signature.freshness.v1

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpSignatureScenario {
    ServiceToServiceV1,
    SignalRelayV1,
    AppletTransactionV1,
    ClientSessionPopV1,
    MimiProviderV1,
    AppletManagedDeviceV1,
    CallInvitationV1,
    ConsentCurrentReadV1,
    RealmActorControlV1,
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
pub const HTTP_SIGNATURE_REQUIRED_PARAMETERS: &[&str] = &["created", "expires", "keyid", "alg"];

const SERVICE_TO_SERVICE_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "content-digest",
        condition: "the request carries a body",
    },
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
        condition: "the request participates in idempotency or replay keying",
    },
];
const SIGNAL_RELAY_V1_CONDITIONAL_COMPONENTS: &[HttpSignatureConditionalComponentDescriptor] =
    &[HttpSignatureConditionalComponentDescriptor {
        component: "destination-service-endpoint-digest",
        condition: "the destination is reached through a shared ingress",
    }];
const APPLET_TRANSACTION_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[];
const CLIENT_SESSION_POP_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "content-digest",
        condition: "the request carries a body",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the request participates in idempotency or replay keying",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "x-arkret-wait-for",
        condition: "the header is present on the request",
    },
];
const MIMI_PROVIDER_V1_CONDITIONAL_COMPONENTS: &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "mimi-room-uri",
        condition: "the endpoint addresses one MIMI room",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the operation is ak.open.mimi.exchange.request_key_material.v1",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "source-trust-domain",
        condition: "the operation is ak.open.mimi.exchange.request_key_material.v1 and the transaction crosses trust domains",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "destination-trust-domain",
        condition: "the operation is ak.open.mimi.exchange.request_key_material.v1 and the transaction crosses trust domains",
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
        condition: "the operation uses an idempotency key",
    },
];
const CALL_INVITATION_V1_CONDITIONAL_COMPONENTS: &[HttpSignatureConditionalComponentDescriptor] =
    &[HttpSignatureConditionalComponentDescriptor {
        component: "destination-service-endpoint-digest",
        condition: "the destination is reached through a shared ingress",
    }];
const CONSENT_CURRENT_READ_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] =
    &[HttpSignatureConditionalComponentDescriptor {
        component: "destination-service-endpoint-digest",
        condition: "the destination is reached through a shared ingress",
    }];
const REALM_ACTOR_CONTROL_V1_CONDITIONAL_COMPONENTS:
    &[HttpSignatureConditionalComponentDescriptor] = &[
    HttpSignatureConditionalComponentDescriptor {
        component: "content-digest",
        condition: "the request carries a body",
    },
    HttpSignatureConditionalComponentDescriptor {
        component: "idempotency-key",
        condition: "the operation uses an idempotency key",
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
            "ak.peer.consent.command.proxy.v1",
            "ak.peer.consent.command.request.v1",
            "ak.peer.consent.command.publish_effects.v1",
            "ak.peer.keys.read.lookup.v1",
            "ak.peer.mls.read.roster_authority.v1",
            "ak.peer.strand.watch.read.current.v1",
            "ak.self.applet.authority.read.material.v1",
            "ak.edge.applet.ghost.read.resolve.v1",
            "ak.self.applet.bot.command.prepare.v1",
            "ak.self.events.command.submit.v1",
            "ak.self.management_review.command.decide.v1",
            "ak.self.management_review.command.request.v1",
            "ak.self.management_review.read.status.v1",
            "ak.edge.applet.configuration.command.execute.v1",
            "ak.self.realm_actor.read.material.v1",
            "ak.peer.realm_actor.read.material.v1",
            "ak.peer.applet.configuration.command.submit.v1",
            "ak.self.keys.backups.read.list.v1",
            "ak.self.keys.backups.command.issue_unlock_challenge.v1",
            "ak.self.keys.backups.command.unlock.v1",
            "ak.peer.mls.read.claim_finality.v1",
            "ak.peer.current_state.read.exact.v1",
        ],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::SignalRelayV1,
        scenario_id: "ak.http_signature.scenario.signal_relay.v1",
        extends: Some(HttpSignatureScenario::ServiceToServiceV1),
        additional_covered_components: &[
            "content-digest",
            "source-service-id",
            "destination-service-id",
            "source-trust-domain",
            "destination-trust-domain",
        ],
        conditional_covered_components: SIGNAL_RELAY_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Content-Digest",
            "Source-Service-ID",
            "Destination-Service-ID",
            "Source-Trust-Domain",
            "Destination-Trust-Domain",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &["ak.peer.signal.command.relay.v1"],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::AppletTransactionV1,
        scenario_id: "ak.http_signature.scenario.applet_transaction.v1",
        extends: None,
        additional_covered_components: &[
            "content-digest",
            "source-service-id",
            "destination-service-id",
            "idempotency-key",
        ],
        conditional_covered_components: APPLET_TRANSACTION_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Content-Digest",
            "Source-Service-ID",
            "Destination-Service-ID",
            "Idempotency-Key",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &["ak.edge.applet.command.transaction.v1"],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::ClientSessionPopV1,
        scenario_id: "ak.http_signature.scenario.client_session_pop.v1",
        extends: None,
        additional_covered_components: &[],
        conditional_covered_components: CLIENT_SESSION_POP_V1_CONDITIONAL_COMPONENTS,
        required_headers: &["Signature", "Signature-Input", "Authorization", "DPoP"],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::MimiProviderV1,
        scenario_id: "ak.http_signature.scenario.mimi_provider.v1",
        extends: None,
        additional_covered_components: &[
            "content-digest",
            "source-service-id",
            "destination-service-id",
            "provider-id",
        ],
        conditional_covered_components: MIMI_PROVIDER_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Content-Digest",
            "Source-Service-ID",
            "Destination-Service-ID",
            "Provider-ID",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[
            "ak.open.mimi.command.notify.v1",
            "ak.open.mimi.command.proxy_download.v1",
            "ak.open.mimi.command.request_consent.v1",
            "ak.open.mimi.command.submit_message.v1",
            "ak.open.mimi.command.update_consent.v1",
            "ak.open.mimi.command.update_room.v1",
            "ak.open.mimi.exchange.request_key_material.v1",
            "ak.open.mimi.read.identifiers.v1",
        ],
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
            "ak.self.blob.upload.create.v1",
            "ak.self.device_messages.command.ack.v1",
            "ak.self.device_messages.read.list.v1",
            "ak.self.keys.keypackages.command.claim.v1",
            "ak.self.keys.keypackages.command.consume.v1",
            "ak.self.keys.keypackages.command.revoke.v1",
            "ak.self.keys.keypackages.read.claim.v1",
            "ak.self.keys.keypackages.upload.create.v1",
            "ak.self.mls.read.group_state_material.v1",
            "ak.self.mls.read.removal_targets.v1",
            "ak.self.mls.read.roster_authority.v1",
            "ak.self.signer_keys.read.resolve.v1",
            "ak.self.current_state.read.exact.v1",
            "ak.self.committed_event.resource.get.v1",
            "ak.self.committed_event.read.scan.v1",
            "ak.self.committed_event.stream.subscribe.v1",
            "ak.self.realm_state_snapshot.read.by_ref.v1",
            "ak.self.realm_state_snapshot.read.manifest_head.v1",
            "ak.self.events.command.submit.v1",
            "ak.self.realm_actor.read.material.v1",
            "ak.self.keys.backups.resource.replace.v1",
            "ak.self.keys.backups.read.list.v1",
            "ak.self.keys.backups.command.issue_unlock_challenge.v1",
            "ak.self.keys.backups.command.unlock.v1",
            "ak.self.keys.keypackages.read.disposal.v1",
            "ak.self.mls.command.issue_join_receipt.v1",
        ],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::CallInvitationV1,
        scenario_id: "ak.http_signature.scenario.call_invitation.v1",
        extends: Some(HttpSignatureScenario::ServiceToServiceV1),
        additional_covered_components: &[
            "content-digest",
            "source-service-id",
            "destination-service-id",
            "source-trust-domain",
            "destination-trust-domain",
        ],
        conditional_covered_components: CALL_INVITATION_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Content-Digest",
            "Source-Service-ID",
            "Destination-Service-ID",
            "Source-Trust-Domain",
            "Destination-Trust-Domain",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[
            "ak.peer.call.invitation.command.relay.v1",
            "ak.peer.call.invitation.read.admission.v1",
            "ak.peer.call.media.exchange.issue_token.v1",
        ],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::ConsentCurrentReadV1,
        scenario_id: "ak.http_signature.scenario.consent_current_read.v1",
        extends: Some(HttpSignatureScenario::ServiceToServiceV1),
        additional_covered_components: &[
            "content-digest",
            "source-service-id",
            "destination-service-id",
            "source-trust-domain",
            "destination-trust-domain",
        ],
        conditional_covered_components: CONSENT_CURRENT_READ_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Content-Digest",
            "Source-Service-ID",
            "Destination-Service-ID",
            "Source-Trust-Domain",
            "Destination-Trust-Domain",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &["ak.peer.consent.read.current.v1"],
    },
    HttpSignatureScenarioDescriptor {
        scenario: HttpSignatureScenario::RealmActorControlV1,
        scenario_id: "ak.http_signature.scenario.realm_actor_control.v1",
        extends: None,
        additional_covered_components: &["arkret-realm-actor-control", "destination-service-id"],
        conditional_covered_components: REALM_ACTOR_CONTROL_V1_CONDITIONAL_COMPONENTS,
        required_headers: &[
            "Signature",
            "Signature-Input",
            "Arkret-Realm-Actor-Control",
            "Destination-Service-ID",
        ],
        freshness_profile_id: "ak.http_signature.freshness.v1",
        operations: &[
            "ak.self.events.command.submit.v1",
            "ak.self.realm_actor.read.material.v1",
        ],
    },
];

pub const fn http_signature_scenario_descriptor(
    scenario: HttpSignatureScenario,
) -> &'static HttpSignatureScenarioDescriptor {
    &HTTP_SIGNATURE_SCENARIOS[scenario as usize]
}
