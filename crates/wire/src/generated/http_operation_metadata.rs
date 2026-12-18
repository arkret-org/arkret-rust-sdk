// @generated; do not edit by hand.
// Generator: tools/generate-http-operation-metadata.py
// Input: registry/contract-registry.json
// Input: openapi/arkret-service-api.openapi.yaml
// Entries: operations=189, response_shapes=38, default_responses=3, idempotency_carriers=33

// Used by:
// - ak.edge.applet.ghost.read.resolve.v1
// - ak.self.committed_event.resource.get.v1
const RESPONSES_200_04D8F4A4A450: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.edge.applet.transaction.command.submit.v1
// - ak.edge.push.registration.command.apply.v1
// - ak.gate.account.authentication_handoff.exchange.create.v1
// - ak.gate.account.command.register.v1
// - ak.gate.account.device_pairing.command.create.v1
// - ak.gate.account.erasure_request.command.create.v1
// - ak.gate.account.identity_creation.command.abandon.v1
// - ak.gate.account.recovery_completion_grant.command.issue.v1
// - ak.peer.account_status.command.submit.v1
// - ak.peer.consent.command.request.v1
// - ak.peer.contact.command.submit.v1
// - ak.peer.erasure_receipt.command.submit.v1
// - ak.peer.invites.command.submit.v1
// - ak.peer.keys.keypackage_claim.read.resolve.v1
// - ak.peer.keys.keypackages.command.claim.v1
// - ak.peer.mimi.consent.command.request.v1
// - ak.peer.mimi.key_material.exchange.request.v1
// - ak.peer.realm_authority.command.handoff.v1
// - ak.root.identity.did_operation.command.submit.v1
// - ak.self.actor_private_events.command.submit.v1
// - ak.self.agent.command.provision.v1
// - ak.self.applet.command.install.v1
// - ak.self.applet.install.read.preview.v1
// - ak.self.call.media_token.exchange.issue.v1
// - ak.self.consent.command.request.v1
// - ak.self.contact.command.request.v1
// - ak.self.contact.command.tombstone.v1
// - ak.self.contact.scope.command.update.v1
// - ak.self.device_messages.command.send.v1
// - ak.self.direct_conversation.read.resolve.v1
// - ak.self.invites.command.dispatch.v1
// - ak.self.keys.keypackages.command.claim.v1
// - ak.self.mls.join_receipt.command.issue.v1
// - ak.self.recovery_session.command.create.v1
// - ak.self.security_transaction.command.create.v1
// - ak.self.sidecar.command.ensure.v1
const RESPONSES_200_1569723762F3: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(409),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.gate.account.device_pairing.command.confirm.v1
// - ak.open.device_pairing.read.resolve.v1
// - ak.open.device_pairing.read.status.v1
// - ak.open.realm_authority_bundle.read.resolve.v1
// - ak.self.endpoint_reconfirmation.command.exchange.v1
const RESPONSES_200_1E9BB44A0AD9: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(404),
    problem(413),
    problem(415),
    problem(422),
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.blob.resource.get.v1
const RESPONSES_200_206_B30A13199F4F: &[HttpResponseDescriptor] = &[
    HttpResponseDescriptor {
        status: 200,
        problem_body: false,
        headers: &[
            "Accept-Ranges",
            "Cache-Control",
            "Content-Disposition",
            "Content-Length",
            "Content-Type",
            "Digest",
        ],
        required_headers: &["Cache-Control", "Content-Disposition", "Content-Type"],
    },
    HttpResponseDescriptor {
        status: 206,
        problem_body: false,
        headers: &[
            "Accept-Ranges",
            "Cache-Control",
            "Content-Disposition",
            "Content-Length",
            "Content-Range",
            "Content-Type",
            "Digest",
        ],
        required_headers: &[
            "Cache-Control",
            "Content-Disposition",
            "Content-Range",
            "Content-Type",
        ],
    },
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(409),
    problem(410),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.invite_locator.command.issue.v1
const RESPONSES_200_247D10B54FFE: &[HttpResponseDescriptor] = &[
    HttpResponseDescriptor {
        status: 200,
        problem_body: false,
        headers: &["Cache-Control"],
        required_headers: &[],
    },
    problem(400),
    problem(401),
    problem(403),
    problem(409),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.edge.applet.protocol.resource.get.v1
// - ak.edge.applet.read.describe.v1
// - ak.find.directory.read.describe.v1
// - ak.open.mimi.provider_directory.resource.get.v1
// - ak.root.identity.read.describe.v1
const RESPONSES_200_26B4122F2EAB: &[HttpResponseDescriptor] =
    &[ok_empty(200), problem(500), problem(503)];

// Used by:
// - ak.find.directory.realm.read.search.v1
const RESPONSES_200_4572D2C8976B: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(410),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.peer.events.command.submit.v1
// - ak.self.realm_join.command.prepare.v1
const RESPONSES_200_4986A73F23EB: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(409),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(501),
    problem(503),
];

// Used by:
// - ak.self.events.command.submit.v1
const RESPONSES_200_52B5DC21FEB5: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(409),
    problem(410),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(501),
    problem(503),
];

// Used by:
// - ak.edge.applet.read.ping.v1
// - ak.edge.applet.realm.read.resolve.v1
// - ak.gate.account.read.onboarding.v1
// - ak.self.account.read.viewer.v1
// - ak.self.agent.participation.resource.get.v1
// - ak.self.invite_receive_policy.resource.get.v1
// - ak.self.signal.stream.subscribe.v1
const RESPONSES_200_53F276E4FC99: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.account.current_principal.resource.get.v1
const RESPONSES_200_5836AD9323AB: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    problem(404),
    problem(413),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.open.invite_locator.read.resolve.v1
const RESPONSES_200_634930196995: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(413),
    problem(415),
    problem(422),
    problem(500),
    problem(503),
];

// Used by:
// - ak.edge.applet.configuration.command.execute.v1
// - ak.edge.push.command.notify.v1
// - ak.gate.account.session_grant.command.revoke.v1
// - ak.peer.applet.configuration.command.submit.v1
// - ak.peer.mls.group_state_material.read.resolve.v1
// - ak.peer.mls.recovery_scope.command.reconcile.v1
// - ak.peer.realm_actor.material.read.resolve.v1
// - ak.self.applet.command.revoke.v1
// - ak.self.applet.configuration.command.submit.v1
// - ak.self.applet.revoke.read.preview.v1
// - ak.self.contact.command.reject.v1
// - ak.self.contact.command.respond.v1
// - ak.self.keys.backups.command.erase.v1
// - ak.self.keys.keypackages.command.consume.v1
// - ak.self.keys.keypackages.command.revoke.v1
// - ak.self.mls.recovery_scope.command.reconcile.v1
// - ak.self.realm_actor.material.read.resolve.v1
// - ak.self.security_transaction.command.continue.v1
const RESPONSES_200_67D61172F396: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(409),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.edge.applet.third_party_location.read.resolve.v1
// - ak.self.contact.read.list.v1
// - ak.self.realm_state_snapshot.resource.get.v1
// - ak.self.recovery_policy.resource.get.v1
const RESPONSES_200_68D007FFD7A6: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.root.identity.document.read.resolve.v1
// - ak.root.identity.log.read.list.v1
const RESPONSES_200_6ED63929BEC9: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(410),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.blob.resource.head.v1
const RESPONSES_200_6F165CA8B813: &[HttpResponseDescriptor] = &[
    HttpResponseDescriptor {
        status: 200,
        problem_body: false,
        headers: &[
            "Accept-Ranges",
            "Cache-Control",
            "Content-Disposition",
            "Content-Length",
            "Content-Type",
            "Digest",
        ],
        required_headers: &["Cache-Control", "Content-Disposition", "Content-Type"],
    },
    ok_empty(400),
    ok_empty(401),
    ok_empty(403),
    ok_empty(404),
    ok_empty(409),
    ok_empty(410),
    HttpResponseDescriptor {
        status: 429,
        problem_body: false,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    ok_empty(500),
    ok_empty(503),
];

// Used by:
// - ak.self.identity.resolution_audit.read.list.v1
const RESPONSES_200_75F2270985DC: &[HttpResponseDescriptor] = &[
    HttpResponseDescriptor {
        status: 200,
        problem_body: false,
        headers: &["Cache-Control"],
        required_headers: &[],
    },
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.recovery_session.proof.command.submit.v1
const RESPONSES_200_7A8B62AAF62B: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(409),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(501),
    problem(503),
];

// Used by:
// - ak.open.service.resolution.resource.get.v1
const RESPONSES_200_7D691A1A33BF: &[HttpResponseDescriptor] = &[
    HttpResponseDescriptor {
        status: 200,
        problem_body: false,
        headers: &["Cache-Control"],
        required_headers: &[],
    },
    problem(404),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.authority_material.read.resolve.v1
// - ak.edge.push.device_registration.command.register.v1
// - ak.gate.account.command.logout.v1
// - ak.gate.account.recovery_policy_approval.command.issue.v1
// - ak.gate.account.security_rotation_approval.command.issue.v1
// - ak.open.mimi.identifier.read.lookup.v1
// - ak.peer.call.invitation.command.relay.v1
// - ak.peer.call.invitation_admission.read.resolve.v1
// - ak.peer.call.media_token.exchange.issue.v1
// - ak.peer.committed_event.read.scan.v1
// - ak.peer.consent.read.current.v1
// - ak.peer.keys.read.lookup.v1
// - ak.peer.mimi.media.command.proxy_download.v1
// - ak.peer.mimi.message.command.submit.v1
// - ak.peer.mimi.strand.command.notify.v1
// - ak.peer.mimi.strand.command.update.v1
// - ak.peer.mls.claim_finality.read.resolve.v1
// - ak.self.authz.effective_grant.read.resolve.v1
// - ak.self.call.invitation.command.send.v1
// - ak.self.committed_event.read.scan.v1
// - ak.self.consent.read.current.v1
// - ak.self.contact.prestate.read.resolve.v1
// - ak.self.device_messages.command.ack.v1
// - ak.self.invite_receive_policy.resource.replace.v1
// - ak.self.keys.backup.unlock_challenge.command.issue.v1
// - ak.self.keys.backups.resource.replace.v1
// - ak.self.keys.keypackage_disposal.read.resolve.v1
// - ak.self.keys.keypackages.command.upload.v1
// - ak.self.keys.read.lookup.v1
// - ak.self.realm_state_snapshot.head.read.resolve.v1
// - ak.self.rtc.ice_configuration.read.resolve.v1
// - ak.self.signal.command.send.v1
const RESPONSES_200_7FC769801A90: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.root.identity.organization_registration.command.prepare.v1
// - ak.root.identity.organization_registration.command.revoke.v1
// - ak.root.identity.service_registration.read.resolve.v1
const RESPONSES_200_98AF693193CC: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.open.principal.resolution.resource.get.v1
const RESPONSES_200_98EDC4EB938E: &[HttpResponseDescriptor] = &[
    HttpResponseDescriptor {
        status: 200,
        problem_body: false,
        headers: &["Cache-Control"],
        required_headers: &[],
    },
    problem(400),
    problem(404),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.root.identity.receipt.read.list.v1
// - ak.self.account_data.read.list.v1
// - ak.self.agent.read.list.v1
// - ak.self.consent.read.list.v1
// - ak.self.device_messages.read.list.v1
// - ak.self.read_cursor.read.list.v1
// - ak.self.realm_link.read.list.v1
// - ak.self.realm_organization.read.list.v1
// - ak.self.sidecar.read.list.v1
// - ak.self.space.read.list.v1
// - ak.self.strand.read.list.v1
const RESPONSES_200_9E76BCDBD279: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(410),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.peer.realm_join.read.bootstrap.v1
const RESPONSES_200_AE2487254820: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(409),
    problem(410),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(501),
    problem(503),
];

// Used by:
// - ak.root.identity.organization_registration.command.ensure.v1
const RESPONSES_200_C1DE4475F324: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(409),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.account.stream.subscribe.v1
// - ak.self.committed_event.stream.subscribe.v1
const RESPONSES_200_C446E1AEFA6E: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(409),
    problem(410),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.peer.mls.roster_authority.read.resolve.v1
// - ak.root.identity.read.resolve.v1
// - ak.self.blob.command.presign.v1
// - ak.self.mls.roster_authority.read.resolve.v1
const RESPONSES_200_CB0924B5936C: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(410),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.keys.backups.read.list.v1
const RESPONSES_200_CBB196905759: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(410),
    problem(413),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.gate.account.session_grant.command.issue.v1
// - ak.gate.account.session_grant.command.refresh.v1
const RESPONSES_200_CCC243251F28: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(409),
    problem(410),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.edge.capture_blob.command.upload.v1
// - ak.self.blob.command.upload.v1
const RESPONSES_200_E2A03539D9CC: &[HttpResponseDescriptor] = &[
    HttpResponseDescriptor {
        status: 200,
        problem_body: false,
        headers: &["X-Arkret-Request-Id"],
        required_headers: &[],
    },
    problem(401),
    problem(403),
    problem(409),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.realm_stream.read.list.v1
const RESPONSES_200_E797121F173E: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(410),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.server.read.describe.v1
const RESPONSES_200_ECD827133A88: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(404),
    HttpResponseDescriptor {
        status: 405,
        problem_body: true,
        headers: &["Allow"],
        required_headers: &[],
    },
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.actor.read.resolve.v1
// - ak.find.directory.realm.read.resolve.v1
// - ak.gate.account.device_pairing.command.claim_code.v1
// - ak.gate.account.device_pairing.command.propose.v1
// - ak.peer.account_status.read.resolve.v1
// - ak.peer.consent.command.proxy.v1
// - ak.peer.consent.effect.command.publish.v1
// - ak.peer.current_state.read.exact.v1
// - ak.peer.mimi.consent.command.update.v1
// - ak.peer.mls.removal_target.read.resolve.v1
// - ak.peer.realm_join.read.preview.v1
// - ak.self.actor_profile.read.resolve.v1
// - ak.self.current_state.read.exact.v1
// - ak.self.endpoint_reconfirmation.command.register.v1
// - ak.self.invite_locator.command.revoke.v1
// - ak.self.keys.backup.delete_challenge.command.issue.v1
// - ak.self.keys.backups.command.unlock.v1
// - ak.self.keys.keypackage_claim.read.resolve.v1
// - ak.self.media_service_binding.read.resolve.v1
// - ak.self.mls.group_state_material.read.resolve.v1
// - ak.self.mls.removal_target.read.resolve.v1
// - ak.self.realm_join.read.preview.v1
// - ak.self.signer_keys.read.resolve.v1
const RESPONSES_200_EE8CE4623382: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.peer.erasure_receipt.resource.get.v1
// - ak.self.account_data.resource.get.v1
// - ak.self.agent.resource.get.v1
// - ak.self.committed_event.delivery_status.resource.get.v1
// - ak.self.mls.content_recovery.resource.get.v1
// - ak.self.recovery_session.resource.get.v1
// - ak.self.security_transaction.resource.get.v1
// - ak.self.sidecar.resource.get.v1
const RESPONSES_200_EEFCFE785145: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    problem(404),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.root.identity.organization_registration.resource.get.v1
const RESPONSES_200_F54235BF7B5B: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    problem(404),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.gate.account.device_pairing.command.approve.v1
// - ak.root.identity.service_registration.command.ensure.v1
const RESPONSES_200_FE702134D355: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(409),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.push.device_registration.command.unregister.v1
const RESPONSES_204_479516CC6F46: &[HttpResponseDescriptor] = &[
    ok_empty(204),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.peer.signal.command.relay.v1
const RESPONSES_204_C77DB1C0ACC0: &[HttpResponseDescriptor] = &[
    ok_empty(204),
    problem(400),
    problem(401),
    problem(403),
    problem(413),
    problem(415),
    problem(422),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &["Retry-After"],
    },
    problem(500),
    problem(503),
];

impl ServiceOperationId {
    /// Explicit HTTP response shapes and headers from the published OpenAPI binding.
    pub fn http_responses(self) -> &'static [HttpResponseDescriptor] {
        match self {
            Self::EdgeAppletActorReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::EdgeAppletAuthorityMaterialReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::EdgeAppletConfigurationCommandExecuteV1 => RESPONSES_200_67D61172F396,
            Self::EdgeAppletGhostReadResolveV1 => RESPONSES_200_04D8F4A4A450,
            Self::EdgeAppletProtocolResourceGetV1 => RESPONSES_200_26B4122F2EAB,
            Self::EdgeAppletReadDescribeV1 => RESPONSES_200_26B4122F2EAB,
            Self::EdgeAppletReadPingV1 => RESPONSES_200_53F276E4FC99,
            Self::EdgeAppletRealmReadResolveV1 => RESPONSES_200_53F276E4FC99,
            Self::EdgeAppletThirdPartyLocationReadResolveV1 => RESPONSES_200_68D007FFD7A6,
            Self::EdgeAppletTransactionCommandSubmitV1 => RESPONSES_200_1569723762F3,
            Self::EdgeCaptureBlobCommandUploadV1 => RESPONSES_200_E2A03539D9CC,
            Self::EdgePushCommandNotifyV1 => RESPONSES_200_67D61172F396,
            Self::EdgePushDeviceRegistrationCommandRegisterV1 => RESPONSES_200_7FC769801A90,
            Self::EdgePushDeviceRegistrationCommandUnregisterV1 => RESPONSES_204_479516CC6F46,
            Self::EdgePushRegistrationCommandApplyV1 => RESPONSES_200_1569723762F3,
            Self::FindDirectoryReadDescribeV1 => RESPONSES_200_26B4122F2EAB,
            Self::FindDirectoryRealmReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::FindDirectoryRealmReadSearchV1 => RESPONSES_200_4572D2C8976B,
            Self::GateAccountAuthenticationHandoffExchangeCreateV1 => RESPONSES_200_1569723762F3,
            Self::GateAccountCommandLogoutV1 => RESPONSES_200_7FC769801A90,
            Self::GateAccountCommandRegisterV1 => RESPONSES_200_1569723762F3,
            Self::GateAccountDevicePairingCommandApproveV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountDevicePairingCommandClaimCodeV1 => RESPONSES_200_EE8CE4623382,
            Self::GateAccountDevicePairingCommandConfirmV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::GateAccountDevicePairingCommandCreateV1 => RESPONSES_200_1569723762F3,
            Self::GateAccountDevicePairingCommandProposeV1 => RESPONSES_200_EE8CE4623382,
            Self::GateAccountErasureRequestCommandCreateV1 => RESPONSES_200_1569723762F3,
            Self::GateAccountIdentityCreationCommandAbandonV1 => RESPONSES_200_1569723762F3,
            Self::GateAccountReadOnboardingV1 => RESPONSES_200_53F276E4FC99,
            Self::GateAccountRecoveryCompletionGrantCommandIssueV1 => RESPONSES_200_1569723762F3,
            Self::GateAccountRecoveryPolicyApprovalCommandIssueV1 => RESPONSES_200_7FC769801A90,
            Self::GateAccountSecurityRotationApprovalCommandIssueV1 => RESPONSES_200_7FC769801A90,
            Self::GateAccountSessionGrantCommandIssueV1 => RESPONSES_200_CCC243251F28,
            Self::GateAccountSessionGrantCommandRefreshV1 => RESPONSES_200_CCC243251F28,
            Self::GateAccountSessionGrantCommandRevokeV1 => RESPONSES_200_67D61172F396,
            Self::OpenDevicePairingReadResolveV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::OpenDevicePairingReadStatusV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::OpenInviteLocatorReadResolveV1 => RESPONSES_200_634930196995,
            Self::OpenMimiIdentifierReadLookupV1 => RESPONSES_200_7FC769801A90,
            Self::OpenMimiProviderDirectoryResourceGetV1 => RESPONSES_200_26B4122F2EAB,
            Self::OpenPrincipalResolutionResourceGetV1 => RESPONSES_200_98EDC4EB938E,
            Self::OpenRealmAuthorityBundleReadResolveV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::OpenServiceResolutionResourceGetV1 => RESPONSES_200_7D691A1A33BF,
            Self::PeerAccountStatusCommandSubmitV1 => RESPONSES_200_1569723762F3,
            Self::PeerAccountStatusReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::PeerAppletConfigurationCommandSubmitV1 => RESPONSES_200_67D61172F396,
            Self::PeerCallInvitationCommandRelayV1 => RESPONSES_200_7FC769801A90,
            Self::PeerCallInvitationAdmissionReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::PeerCallMediaTokenExchangeIssueV1 => RESPONSES_200_7FC769801A90,
            Self::PeerCommittedEventReadScanV1 => RESPONSES_200_7FC769801A90,
            Self::PeerConsentCommandProxyV1 => RESPONSES_200_EE8CE4623382,
            Self::PeerConsentCommandRequestV1 => RESPONSES_200_1569723762F3,
            Self::PeerConsentEffectCommandPublishV1 => RESPONSES_200_EE8CE4623382,
            Self::PeerConsentReadCurrentV1 => RESPONSES_200_7FC769801A90,
            Self::PeerContactCommandSubmitV1 => RESPONSES_200_1569723762F3,
            Self::PeerCurrentStateReadExactV1 => RESPONSES_200_EE8CE4623382,
            Self::PeerErasureReceiptCommandSubmitV1 => RESPONSES_200_1569723762F3,
            Self::PeerErasureReceiptResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::PeerEventsCommandSubmitV1 => RESPONSES_200_4986A73F23EB,
            Self::PeerInvitesCommandSubmitV1 => RESPONSES_200_1569723762F3,
            Self::PeerKeysKeypackageClaimReadResolveV1 => RESPONSES_200_1569723762F3,
            Self::PeerKeysKeypackagesCommandClaimV1 => RESPONSES_200_1569723762F3,
            Self::PeerKeysReadLookupV1 => RESPONSES_200_7FC769801A90,
            Self::PeerMimiConsentCommandRequestV1 => RESPONSES_200_1569723762F3,
            Self::PeerMimiConsentCommandUpdateV1 => RESPONSES_200_EE8CE4623382,
            Self::PeerMimiKeyMaterialExchangeRequestV1 => RESPONSES_200_1569723762F3,
            Self::PeerMimiMediaCommandProxyDownloadV1 => RESPONSES_200_7FC769801A90,
            Self::PeerMimiMessageCommandSubmitV1 => RESPONSES_200_7FC769801A90,
            Self::PeerMimiStrandCommandNotifyV1 => RESPONSES_200_7FC769801A90,
            Self::PeerMimiStrandCommandUpdateV1 => RESPONSES_200_7FC769801A90,
            Self::PeerMlsClaimFinalityReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::PeerMlsGroupStateMaterialReadResolveV1 => RESPONSES_200_67D61172F396,
            Self::PeerMlsRecoveryScopeCommandReconcileV1 => RESPONSES_200_67D61172F396,
            Self::PeerMlsRemovalTargetReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::PeerMlsRosterAuthorityReadResolveV1 => RESPONSES_200_CB0924B5936C,
            Self::PeerRealmActorMaterialReadResolveV1 => RESPONSES_200_67D61172F396,
            Self::PeerRealmAuthorityCommandHandoffV1 => RESPONSES_200_1569723762F3,
            Self::PeerRealmJoinReadBootstrapV1 => RESPONSES_200_AE2487254820,
            Self::PeerRealmJoinReadPreviewV1 => RESPONSES_200_EE8CE4623382,
            Self::PeerSignalCommandRelayV1 => RESPONSES_204_C77DB1C0ACC0,
            Self::RootIdentityDidOperationCommandSubmitV1 => RESPONSES_200_1569723762F3,
            Self::RootIdentityDocumentReadResolveV1 => RESPONSES_200_6ED63929BEC9,
            Self::RootIdentityLogReadListV1 => RESPONSES_200_6ED63929BEC9,
            Self::RootIdentityOrganizationRegistrationCommandEnsureV1 => RESPONSES_200_C1DE4475F324,
            Self::RootIdentityOrganizationRegistrationCommandPrepareV1 => {
                RESPONSES_200_98AF693193CC
            }
            Self::RootIdentityOrganizationRegistrationCommandRevokeV1 => RESPONSES_200_98AF693193CC,
            Self::RootIdentityOrganizationRegistrationResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::RootIdentityReadDescribeV1 => RESPONSES_200_26B4122F2EAB,
            Self::RootIdentityReadResolveV1 => RESPONSES_200_CB0924B5936C,
            Self::RootIdentityReceiptReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::RootIdentityServiceRegistrationCommandEnsureV1 => RESPONSES_200_FE702134D355,
            Self::RootIdentityServiceRegistrationReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfAccountCurrentPrincipalResourceGetV1 => RESPONSES_200_5836AD9323AB,
            Self::SelfAccountReadViewerV1 => RESPONSES_200_53F276E4FC99,
            Self::SelfAccountStreamSubscribeV1 => RESPONSES_200_C446E1AEFA6E,
            Self::SelfAccountDataReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfAccountDataResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::SelfActorPrivateEventsCommandSubmitV1 => RESPONSES_200_1569723762F3,
            Self::SelfActorProfileReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfAgentCommandProvisionV1 => RESPONSES_200_1569723762F3,
            Self::SelfAgentParticipationResourceGetV1 => RESPONSES_200_53F276E4FC99,
            Self::SelfAgentReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfAgentResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::SelfAppletCommandInstallV1 => RESPONSES_200_1569723762F3,
            Self::SelfAppletCommandRevokeV1 => RESPONSES_200_67D61172F396,
            Self::SelfAppletConfigurationCommandSubmitV1 => RESPONSES_200_67D61172F396,
            Self::SelfAppletInstallReadPreviewV1 => RESPONSES_200_1569723762F3,
            Self::SelfAppletRevokeReadPreviewV1 => RESPONSES_200_67D61172F396,
            Self::SelfAuthzEffectiveGrantReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::SelfBlobCommandPresignV1 => RESPONSES_200_CB0924B5936C,
            Self::SelfBlobCommandUploadV1 => RESPONSES_200_E2A03539D9CC,
            Self::SelfBlobResourceGetV1 => RESPONSES_200_206_B30A13199F4F,
            Self::SelfBlobResourceHeadV1 => RESPONSES_200_6F165CA8B813,
            Self::SelfCallInvitationCommandSendV1 => RESPONSES_200_7FC769801A90,
            Self::SelfCallMediaTokenExchangeIssueV1 => RESPONSES_200_1569723762F3,
            Self::SelfCommittedEventDeliveryStatusResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::SelfCommittedEventReadScanV1 => RESPONSES_200_7FC769801A90,
            Self::SelfCommittedEventResourceGetV1 => RESPONSES_200_04D8F4A4A450,
            Self::SelfCommittedEventStreamSubscribeV1 => RESPONSES_200_C446E1AEFA6E,
            Self::SelfConsentCommandRequestV1 => RESPONSES_200_1569723762F3,
            Self::SelfConsentReadCurrentV1 => RESPONSES_200_7FC769801A90,
            Self::SelfConsentReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfContactCommandRejectV1 => RESPONSES_200_67D61172F396,
            Self::SelfContactCommandRequestV1 => RESPONSES_200_1569723762F3,
            Self::SelfContactCommandRespondV1 => RESPONSES_200_67D61172F396,
            Self::SelfContactCommandTombstoneV1 => RESPONSES_200_1569723762F3,
            Self::SelfContactPrestateReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::SelfContactReadListV1 => RESPONSES_200_68D007FFD7A6,
            Self::SelfContactScopeCommandUpdateV1 => RESPONSES_200_1569723762F3,
            Self::SelfCurrentStateReadExactV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfDeviceMessagesCommandAckV1 => RESPONSES_200_7FC769801A90,
            Self::SelfDeviceMessagesCommandSendV1 => RESPONSES_200_1569723762F3,
            Self::SelfDeviceMessagesReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfDirectConversationReadResolveV1 => RESPONSES_200_1569723762F3,
            Self::SelfEndpointReconfirmationCommandExchangeV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::SelfEndpointReconfirmationCommandRegisterV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfEventsCommandSubmitV1 => RESPONSES_200_52B5DC21FEB5,
            Self::SelfIdentityResolutionAuditReadListV1 => RESPONSES_200_75F2270985DC,
            Self::SelfInviteLocatorCommandIssueV1 => RESPONSES_200_247D10B54FFE,
            Self::SelfInviteLocatorCommandRevokeV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfInviteReceivePolicyResourceGetV1 => RESPONSES_200_53F276E4FC99,
            Self::SelfInviteReceivePolicyResourceReplaceV1 => RESPONSES_200_7FC769801A90,
            Self::SelfInvitesCommandDispatchV1 => RESPONSES_200_1569723762F3,
            Self::SelfKeysBackupDeleteChallengeCommandIssueV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfKeysBackupUnlockChallengeCommandIssueV1 => RESPONSES_200_7FC769801A90,
            Self::SelfKeysBackupsCommandEraseV1 => RESPONSES_200_67D61172F396,
            Self::SelfKeysBackupsCommandUnlockV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfKeysBackupsReadListV1 => RESPONSES_200_CBB196905759,
            Self::SelfKeysBackupsResourceReplaceV1 => RESPONSES_200_7FC769801A90,
            Self::SelfKeysKeypackageClaimReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfKeysKeypackageDisposalReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::SelfKeysKeypackagesCommandClaimV1 => RESPONSES_200_1569723762F3,
            Self::SelfKeysKeypackagesCommandConsumeV1 => RESPONSES_200_67D61172F396,
            Self::SelfKeysKeypackagesCommandRevokeV1 => RESPONSES_200_67D61172F396,
            Self::SelfKeysKeypackagesCommandUploadV1 => RESPONSES_200_7FC769801A90,
            Self::SelfKeysReadLookupV1 => RESPONSES_200_7FC769801A90,
            Self::SelfMediaServiceBindingReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfMlsContentRecoveryResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::SelfMlsGroupStateMaterialReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfMlsJoinReceiptCommandIssueV1 => RESPONSES_200_1569723762F3,
            Self::SelfMlsRecoveryScopeCommandReconcileV1 => RESPONSES_200_67D61172F396,
            Self::SelfMlsRemovalTargetReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfMlsRosterAuthorityReadResolveV1 => RESPONSES_200_CB0924B5936C,
            Self::SelfReadCursorReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfRealmActorMaterialReadResolveV1 => RESPONSES_200_67D61172F396,
            Self::SelfRealmJoinCommandPrepareV1 => RESPONSES_200_4986A73F23EB,
            Self::SelfRealmJoinReadPreviewV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfRealmLinkReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfRealmOrganizationReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfRealmStateSnapshotHeadReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::SelfRealmStateSnapshotResourceGetV1 => RESPONSES_200_68D007FFD7A6,
            Self::SelfRealmStreamReadListV1 => RESPONSES_200_E797121F173E,
            Self::SelfRecoveryPolicyResourceGetV1 => RESPONSES_200_68D007FFD7A6,
            Self::SelfRecoverySessionCommandCreateV1 => RESPONSES_200_1569723762F3,
            Self::SelfRecoverySessionProofCommandSubmitV1 => RESPONSES_200_7A8B62AAF62B,
            Self::SelfRecoverySessionResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::SelfRtcIceConfigurationReadResolveV1 => RESPONSES_200_7FC769801A90,
            Self::SelfSecurityTransactionCommandContinueV1 => RESPONSES_200_67D61172F396,
            Self::SelfSecurityTransactionCommandCreateV1 => RESPONSES_200_1569723762F3,
            Self::SelfSecurityTransactionResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::SelfSidecarCommandEnsureV1 => RESPONSES_200_1569723762F3,
            Self::SelfSidecarReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfSidecarResourceGetV1 => RESPONSES_200_EEFCFE785145,
            Self::SelfSignalCommandSendV1 => RESPONSES_200_7FC769801A90,
            Self::SelfSignalStreamSubscribeV1 => RESPONSES_200_53F276E4FC99,
            Self::SelfSignerKeysReadResolveV1 => RESPONSES_200_EE8CE4623382,
            Self::SelfSpaceReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::SelfStrandReadListV1 => RESPONSES_200_9E76BCDBD279,
            Self::ServerReadDescribeV1 => RESPONSES_200_ECD827133A88,
        }
    }

    /// OpenAPI `default` fallback response descriptor, if declared by the operation.
    pub fn http_default_response(self) -> Option<HttpDefaultResponseDescriptor> {
        match self {
            Self::PeerMlsClaimFinalityReadResolveV1 => Some(default_problem()),
            Self::SelfKeysKeypackageDisposalReadResolveV1 => Some(default_problem()),
            Self::SelfMlsJoinReceiptCommandIssueV1 => Some(default_problem()),
            _ => None,
        }
    }

    /// Published carrier for operations using the idempotency-key mechanism.
    pub fn idempotency_carrier(self) -> Option<IdempotencyCarrier> {
        match self {
            Self::EdgeAppletTransactionCommandSubmitV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::EdgeCaptureBlobCommandUploadV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::EdgePushCommandNotifyV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            Self::GateAccountDevicePairingCommandClaimCodeV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::GateAccountDevicePairingCommandConfirmV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::GateAccountDevicePairingCommandCreateV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::GateAccountDevicePairingCommandProposeV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::PeerAccountStatusCommandSubmitV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::PeerConsentCommandRequestV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::PeerContactCommandSubmitV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            Self::PeerErasureReceiptCommandSubmitV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::PeerInvitesCommandSubmitV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            Self::PeerKeysKeypackagesCommandClaimV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::PeerMimiConsentCommandRequestV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::PeerMimiKeyMaterialExchangeRequestV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfAgentCommandProvisionV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfAppletCommandInstallV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            Self::SelfAppletCommandRevokeV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            Self::SelfBlobCommandUploadV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            Self::SelfConsentCommandRequestV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfContactCommandRejectV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            Self::SelfContactCommandRequestV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfContactCommandRespondV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfContactCommandTombstoneV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfContactScopeCommandUpdateV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfDeviceMessagesCommandSendV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfEndpointReconfirmationCommandExchangeV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfEndpointReconfirmationCommandRegisterV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfInviteLocatorCommandIssueV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfInvitesCommandDispatchV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfKeysBackupsResourceReplaceV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfKeysKeypackagesCommandClaimV1 => {
                Some(IdempotencyCarrier::Header("Idempotency-Key"))
            }
            Self::SelfSidecarCommandEnsureV1 => Some(IdempotencyCarrier::Header("Idempotency-Key")),
            _ => None,
        }
    }
}
