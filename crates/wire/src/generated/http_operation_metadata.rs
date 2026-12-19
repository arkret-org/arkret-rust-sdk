// @generated; do not edit by hand.
// Generator: tools/generate-http-operation-metadata.py
// Input: registry/contract-registry.json
// Input: openapi/arkret-service-api.openapi.yaml
// Entries: operations=189, response_shapes=34, default_responses=3, idempotency_carriers=33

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
const RESPONSES_200_03AE15CAA29E: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.recovery_session.proof.command.submit.v1
const RESPONSES_200_07D27302864A: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.blob.resource.head.v1
const RESPONSES_200_14046F359EF0: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: false,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.blob.resource.get.v1
const RESPONSES_200_206_67E743E750B8: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.keys.backups.read.list.v1
const RESPONSES_200_210BA9E63F0A: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.capture_blob.command.upload.v1
// - ak.self.blob.command.upload.v1
const RESPONSES_200_2AEF694DE4E2: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.events.command.submit.v1
const RESPONSES_200_2BABC3FEEA99: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.gate.account.device_pairing.command.confirm.v1
// - ak.open.device_pairing.read.resolve.v1
// - ak.open.device_pairing.read.status.v1
// - ak.open.realm_authority_bundle.read.resolve.v1
// - ak.self.endpoint_reconfirmation.command.exchange.v1
const RESPONSES_200_36A5C0B105B7: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(404),
    problem(413),
    problem(415),
    problem(422),
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.read.ping.v1
// - ak.edge.applet.realm.read.resolve.v1
// - ak.gate.account.read.onboarding.v1
// - ak.self.account.read.viewer.v1
// - ak.self.agent.participation.resource.get.v1
// - ak.self.invite_receive_policy.resource.get.v1
// - ak.self.signal.stream.subscribe.v1
const RESPONSES_200_3FB9D1FFD36B: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.invite_locator.command.issue.v1
const RESPONSES_200_4BB0FF1944E6: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.peer.events.command.submit.v1
// - ak.self.realm_join.command.prepare.v1
const RESPONSES_200_4D43AA2F6F0D: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.identity.resolution_audit.read.list.v1
const RESPONSES_200_5143E82A7C43: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.gate.account.session_grant.command.issue.v1
// - ak.gate.account.session_grant.command.refresh.v1
const RESPONSES_200_6E00FF76980C: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.ghost.read.resolve.v1
// - ak.self.committed_event.resource.get.v1
const RESPONSES_200_79A3BE82E37E: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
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
// - ak.find.directory.realm.read.search.v1
const RESPONSES_200_881A99D300AC: &[HttpResponseDescriptor] = &[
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
// - ak.root.identity.organization_registration.command.prepare.v1
// - ak.root.identity.organization_registration.command.revoke.v1
// - ak.root.identity.service_registration.read.resolve.v1
// - ak.self.actor_profile.read.resolve.v1
// - ak.self.committed_event.read.scan.v1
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
// - ak.peer.realm_join.read.bootstrap.v1
const RESPONSES_200_9A06D3E80C2F: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.account.current_principal.resource.get.v1
const RESPONSES_200_A010FAE2242A: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.third_party_location.read.resolve.v1
// - ak.self.contact.read.list.v1
// - ak.self.realm_state_snapshot.resource.get.v1
// - ak.self.recovery_policy.resource.get.v1
const RESPONSES_200_B6FA66FCDFEC: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.open.invite_locator.read.resolve.v1
const RESPONSES_200_BF1BEEC16460: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(413),
    problem(415),
    problem(422),
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.configuration.command.execute.v1
// - ak.edge.push.command.notify.v1
// - ak.gate.account.session_grant.command.revoke.v1
// - ak.peer.applet.configuration.command.submit.v1
// - ak.peer.mls.group_state_material.read.resolve.v1
// - ak.peer.mls.recovery_scope.command.reconcile.v1
// - ak.peer.realm_actor.material.read.resolve.v1
// - ak.root.identity.organization_registration.command.ensure.v1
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
// - ak.peer.mls.roster_authority.read.resolve.v1
// - ak.root.identity.read.resolve.v1
// - ak.self.blob.command.presign.v1
// - ak.self.mls.roster_authority.read.resolve.v1
const RESPONSES_200_C3799E7E4431: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.protocol.resource.get.v1
// - ak.edge.applet.read.describe.v1
// - ak.find.directory.read.describe.v1
// - ak.open.mimi.provider_directory.resource.get.v1
// - ak.root.identity.read.describe.v1
const RESPONSES_200_C6EEB346248E: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(500),
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.root.identity.document.read.resolve.v1
// - ak.root.identity.log.read.list.v1
const RESPONSES_200_DE0B683D6C5E: &[HttpResponseDescriptor] = &[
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
const RESPONSES_200_E26CBF9D92F2: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.self.realm_stream.read.list.v1
const RESPONSES_200_E6376EC3D847: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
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
// - ak.peer.erasure_receipt.resource.get.v1
// - ak.root.identity.organization_registration.resource.get.v1
// - ak.self.account_data.resource.get.v1
// - ak.self.agent.resource.get.v1
// - ak.self.committed_event.delivery_status.resource.get.v1
// - ak.self.mls.content_recovery.resource.get.v1
// - ak.self.recovery_session.resource.get.v1
// - ak.self.security_transaction.resource.get.v1
// - ak.self.sidecar.resource.get.v1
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
// - ak.self.account.stream.subscribe.v1
// - ak.self.committed_event.stream.subscribe.v1
const RESPONSES_200_FCC73C72DCAC: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.applet.transaction.command.submit.v1
// - ak.edge.push.registration.command.apply.v1
// - ak.gate.account.authentication_handoff.exchange.create.v1
// - ak.gate.account.command.register.v1
// - ak.gate.account.device_pairing.command.approve.v1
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
// - ak.root.identity.service_registration.command.ensure.v1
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
// - ak.peer.signal.command.relay.v1
const RESPONSES_204_F2CFF9D2798A: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

// Used by:
// - ak.edge.push.device_registration.command.unregister.v1
const RESPONSES_204_F512A5C4B0DA: &[HttpResponseDescriptor] = &[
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
    HttpResponseDescriptor {
        status: 503,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
];

impl ServiceOperationId {
    /// Explicit HTTP response shapes and headers from the published OpenAPI binding.
    pub fn http_responses(self) -> &'static [HttpResponseDescriptor] {
        match self {
            Self::EdgeAppletActorReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::EdgeAppletAuthorityMaterialReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::EdgeAppletConfigurationCommandExecuteV1 => RESPONSES_200_C1DE4475F324,
            Self::EdgeAppletGhostReadResolveV1 => RESPONSES_200_79A3BE82E37E,
            Self::EdgeAppletProtocolResourceGetV1 => RESPONSES_200_C6EEB346248E,
            Self::EdgeAppletReadDescribeV1 => RESPONSES_200_C6EEB346248E,
            Self::EdgeAppletReadPingV1 => RESPONSES_200_3FB9D1FFD36B,
            Self::EdgeAppletRealmReadResolveV1 => RESPONSES_200_3FB9D1FFD36B,
            Self::EdgeAppletThirdPartyLocationReadResolveV1 => RESPONSES_200_B6FA66FCDFEC,
            Self::EdgeAppletTransactionCommandSubmitV1 => RESPONSES_200_FE702134D355,
            Self::EdgeCaptureBlobCommandUploadV1 => RESPONSES_200_2AEF694DE4E2,
            Self::EdgePushCommandNotifyV1 => RESPONSES_200_C1DE4475F324,
            Self::EdgePushDeviceRegistrationCommandRegisterV1 => RESPONSES_200_03AE15CAA29E,
            Self::EdgePushDeviceRegistrationCommandUnregisterV1 => RESPONSES_204_F512A5C4B0DA,
            Self::EdgePushRegistrationCommandApplyV1 => RESPONSES_200_FE702134D355,
            Self::FindDirectoryReadDescribeV1 => RESPONSES_200_C6EEB346248E,
            Self::FindDirectoryRealmReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::FindDirectoryRealmReadSearchV1 => RESPONSES_200_881A99D300AC,
            Self::GateAccountAuthenticationHandoffExchangeCreateV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountCommandLogoutV1 => RESPONSES_200_03AE15CAA29E,
            Self::GateAccountCommandRegisterV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountDevicePairingCommandApproveV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountDevicePairingCommandClaimCodeV1 => RESPONSES_200_98AF693193CC,
            Self::GateAccountDevicePairingCommandConfirmV1 => RESPONSES_200_36A5C0B105B7,
            Self::GateAccountDevicePairingCommandCreateV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountDevicePairingCommandProposeV1 => RESPONSES_200_98AF693193CC,
            Self::GateAccountErasureRequestCommandCreateV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountIdentityCreationCommandAbandonV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountReadOnboardingV1 => RESPONSES_200_3FB9D1FFD36B,
            Self::GateAccountRecoveryCompletionGrantCommandIssueV1 => RESPONSES_200_FE702134D355,
            Self::GateAccountRecoveryPolicyApprovalCommandIssueV1 => RESPONSES_200_03AE15CAA29E,
            Self::GateAccountSecurityRotationApprovalCommandIssueV1 => RESPONSES_200_03AE15CAA29E,
            Self::GateAccountSessionGrantCommandIssueV1 => RESPONSES_200_6E00FF76980C,
            Self::GateAccountSessionGrantCommandRefreshV1 => RESPONSES_200_6E00FF76980C,
            Self::GateAccountSessionGrantCommandRevokeV1 => RESPONSES_200_C1DE4475F324,
            Self::OpenDevicePairingReadResolveV1 => RESPONSES_200_36A5C0B105B7,
            Self::OpenDevicePairingReadStatusV1 => RESPONSES_200_36A5C0B105B7,
            Self::OpenInviteLocatorReadResolveV1 => RESPONSES_200_BF1BEEC16460,
            Self::OpenMimiIdentifierReadLookupV1 => RESPONSES_200_03AE15CAA29E,
            Self::OpenMimiProviderDirectoryResourceGetV1 => RESPONSES_200_C6EEB346248E,
            Self::OpenPrincipalResolutionResourceGetV1 => RESPONSES_200_98EDC4EB938E,
            Self::OpenRealmAuthorityBundleReadResolveV1 => RESPONSES_200_36A5C0B105B7,
            Self::OpenServiceResolutionResourceGetV1 => RESPONSES_200_7D691A1A33BF,
            Self::PeerAccountStatusCommandSubmitV1 => RESPONSES_200_FE702134D355,
            Self::PeerAccountStatusReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::PeerAppletConfigurationCommandSubmitV1 => RESPONSES_200_C1DE4475F324,
            Self::PeerCallInvitationCommandRelayV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerCallInvitationAdmissionReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerCallMediaTokenExchangeIssueV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerCommittedEventReadScanV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerConsentCommandProxyV1 => RESPONSES_200_98AF693193CC,
            Self::PeerConsentCommandRequestV1 => RESPONSES_200_FE702134D355,
            Self::PeerConsentEffectCommandPublishV1 => RESPONSES_200_98AF693193CC,
            Self::PeerConsentReadCurrentV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerContactCommandSubmitV1 => RESPONSES_200_FE702134D355,
            Self::PeerCurrentStateReadExactV1 => RESPONSES_200_98AF693193CC,
            Self::PeerErasureReceiptCommandSubmitV1 => RESPONSES_200_FE702134D355,
            Self::PeerErasureReceiptResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::PeerEventsCommandSubmitV1 => RESPONSES_200_4D43AA2F6F0D,
            Self::PeerInvitesCommandSubmitV1 => RESPONSES_200_FE702134D355,
            Self::PeerKeysKeypackageClaimReadResolveV1 => RESPONSES_200_FE702134D355,
            Self::PeerKeysKeypackagesCommandClaimV1 => RESPONSES_200_FE702134D355,
            Self::PeerKeysReadLookupV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerMimiConsentCommandRequestV1 => RESPONSES_200_FE702134D355,
            Self::PeerMimiConsentCommandUpdateV1 => RESPONSES_200_98AF693193CC,
            Self::PeerMimiKeyMaterialExchangeRequestV1 => RESPONSES_200_FE702134D355,
            Self::PeerMimiMediaCommandProxyDownloadV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerMimiMessageCommandSubmitV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerMimiStrandCommandNotifyV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerMimiStrandCommandUpdateV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerMlsClaimFinalityReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::PeerMlsGroupStateMaterialReadResolveV1 => RESPONSES_200_C1DE4475F324,
            Self::PeerMlsRecoveryScopeCommandReconcileV1 => RESPONSES_200_C1DE4475F324,
            Self::PeerMlsRemovalTargetReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::PeerMlsRosterAuthorityReadResolveV1 => RESPONSES_200_C3799E7E4431,
            Self::PeerRealmActorMaterialReadResolveV1 => RESPONSES_200_C1DE4475F324,
            Self::PeerRealmAuthorityCommandHandoffV1 => RESPONSES_200_FE702134D355,
            Self::PeerRealmJoinReadBootstrapV1 => RESPONSES_200_9A06D3E80C2F,
            Self::PeerRealmJoinReadPreviewV1 => RESPONSES_200_98AF693193CC,
            Self::PeerSignalCommandRelayV1 => RESPONSES_204_F2CFF9D2798A,
            Self::RootIdentityDidOperationCommandSubmitV1 => RESPONSES_200_FE702134D355,
            Self::RootIdentityDocumentReadResolveV1 => RESPONSES_200_DE0B683D6C5E,
            Self::RootIdentityLogReadListV1 => RESPONSES_200_DE0B683D6C5E,
            Self::RootIdentityOrganizationRegistrationCommandEnsureV1 => RESPONSES_200_C1DE4475F324,
            Self::RootIdentityOrganizationRegistrationCommandPrepareV1 => {
                RESPONSES_200_98AF693193CC
            }
            Self::RootIdentityOrganizationRegistrationCommandRevokeV1 => RESPONSES_200_98AF693193CC,
            Self::RootIdentityOrganizationRegistrationResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::RootIdentityReadDescribeV1 => RESPONSES_200_C6EEB346248E,
            Self::RootIdentityReadResolveV1 => RESPONSES_200_C3799E7E4431,
            Self::RootIdentityReceiptReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::RootIdentityServiceRegistrationCommandEnsureV1 => RESPONSES_200_FE702134D355,
            Self::RootIdentityServiceRegistrationReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfAccountCurrentPrincipalResourceGetV1 => RESPONSES_200_A010FAE2242A,
            Self::SelfAccountReadViewerV1 => RESPONSES_200_3FB9D1FFD36B,
            Self::SelfAccountStreamSubscribeV1 => RESPONSES_200_FCC73C72DCAC,
            Self::SelfAccountDataReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfAccountDataResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::SelfActorPrivateEventsCommandSubmitV1 => RESPONSES_200_FE702134D355,
            Self::SelfActorProfileReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfAgentCommandProvisionV1 => RESPONSES_200_FE702134D355,
            Self::SelfAgentParticipationResourceGetV1 => RESPONSES_200_3FB9D1FFD36B,
            Self::SelfAgentReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfAgentResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::SelfAppletCommandInstallV1 => RESPONSES_200_FE702134D355,
            Self::SelfAppletCommandRevokeV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfAppletConfigurationCommandSubmitV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfAppletInstallReadPreviewV1 => RESPONSES_200_FE702134D355,
            Self::SelfAppletRevokeReadPreviewV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfAuthzEffectiveGrantReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfBlobCommandPresignV1 => RESPONSES_200_C3799E7E4431,
            Self::SelfBlobCommandUploadV1 => RESPONSES_200_2AEF694DE4E2,
            Self::SelfBlobResourceGetV1 => RESPONSES_200_206_67E743E750B8,
            Self::SelfBlobResourceHeadV1 => RESPONSES_200_14046F359EF0,
            Self::SelfCallInvitationCommandSendV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfCallMediaTokenExchangeIssueV1 => RESPONSES_200_FE702134D355,
            Self::SelfCommittedEventDeliveryStatusResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::SelfCommittedEventReadScanV1 => RESPONSES_200_98AF693193CC,
            Self::SelfCommittedEventResourceGetV1 => RESPONSES_200_79A3BE82E37E,
            Self::SelfCommittedEventStreamSubscribeV1 => RESPONSES_200_FCC73C72DCAC,
            Self::SelfConsentCommandRequestV1 => RESPONSES_200_FE702134D355,
            Self::SelfConsentReadCurrentV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfConsentReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfContactCommandRejectV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfContactCommandRequestV1 => RESPONSES_200_FE702134D355,
            Self::SelfContactCommandRespondV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfContactCommandTombstoneV1 => RESPONSES_200_FE702134D355,
            Self::SelfContactPrestateReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfContactReadListV1 => RESPONSES_200_B6FA66FCDFEC,
            Self::SelfContactScopeCommandUpdateV1 => RESPONSES_200_FE702134D355,
            Self::SelfCurrentStateReadExactV1 => RESPONSES_200_98AF693193CC,
            Self::SelfDeviceMessagesCommandAckV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfDeviceMessagesCommandSendV1 => RESPONSES_200_FE702134D355,
            Self::SelfDeviceMessagesReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfDirectConversationReadResolveV1 => RESPONSES_200_FE702134D355,
            Self::SelfEndpointReconfirmationCommandExchangeV1 => RESPONSES_200_36A5C0B105B7,
            Self::SelfEndpointReconfirmationCommandRegisterV1 => RESPONSES_200_98AF693193CC,
            Self::SelfEventsCommandSubmitV1 => RESPONSES_200_2BABC3FEEA99,
            Self::SelfIdentityResolutionAuditReadListV1 => RESPONSES_200_5143E82A7C43,
            Self::SelfInviteLocatorCommandIssueV1 => RESPONSES_200_4BB0FF1944E6,
            Self::SelfInviteLocatorCommandRevokeV1 => RESPONSES_200_98AF693193CC,
            Self::SelfInviteReceivePolicyResourceGetV1 => RESPONSES_200_3FB9D1FFD36B,
            Self::SelfInviteReceivePolicyResourceReplaceV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfInvitesCommandDispatchV1 => RESPONSES_200_FE702134D355,
            Self::SelfKeysBackupDeleteChallengeCommandIssueV1 => RESPONSES_200_98AF693193CC,
            Self::SelfKeysBackupUnlockChallengeCommandIssueV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfKeysBackupsCommandEraseV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfKeysBackupsCommandUnlockV1 => RESPONSES_200_98AF693193CC,
            Self::SelfKeysBackupsReadListV1 => RESPONSES_200_210BA9E63F0A,
            Self::SelfKeysBackupsResourceReplaceV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfKeysKeypackageClaimReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfKeysKeypackageDisposalReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfKeysKeypackagesCommandClaimV1 => RESPONSES_200_FE702134D355,
            Self::SelfKeysKeypackagesCommandConsumeV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfKeysKeypackagesCommandRevokeV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfKeysKeypackagesCommandUploadV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfKeysReadLookupV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfMediaServiceBindingReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfMlsContentRecoveryResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::SelfMlsGroupStateMaterialReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfMlsJoinReceiptCommandIssueV1 => RESPONSES_200_FE702134D355,
            Self::SelfMlsRecoveryScopeCommandReconcileV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfMlsRemovalTargetReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfMlsRosterAuthorityReadResolveV1 => RESPONSES_200_C3799E7E4431,
            Self::SelfReadCursorReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfRealmActorMaterialReadResolveV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfRealmJoinCommandPrepareV1 => RESPONSES_200_4D43AA2F6F0D,
            Self::SelfRealmJoinReadPreviewV1 => RESPONSES_200_98AF693193CC,
            Self::SelfRealmLinkReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfRealmOrganizationReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfRealmStateSnapshotHeadReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfRealmStateSnapshotResourceGetV1 => RESPONSES_200_B6FA66FCDFEC,
            Self::SelfRealmStreamReadListV1 => RESPONSES_200_E6376EC3D847,
            Self::SelfRecoveryPolicyResourceGetV1 => RESPONSES_200_B6FA66FCDFEC,
            Self::SelfRecoverySessionCommandCreateV1 => RESPONSES_200_FE702134D355,
            Self::SelfRecoverySessionProofCommandSubmitV1 => RESPONSES_200_07D27302864A,
            Self::SelfRecoverySessionResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::SelfRtcIceConfigurationReadResolveV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfSecurityTransactionCommandContinueV1 => RESPONSES_200_C1DE4475F324,
            Self::SelfSecurityTransactionCommandCreateV1 => RESPONSES_200_FE702134D355,
            Self::SelfSecurityTransactionResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::SelfSidecarCommandEnsureV1 => RESPONSES_200_FE702134D355,
            Self::SelfSidecarReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfSidecarResourceGetV1 => RESPONSES_200_F54235BF7B5B,
            Self::SelfSignalCommandSendV1 => RESPONSES_200_03AE15CAA29E,
            Self::SelfSignalStreamSubscribeV1 => RESPONSES_200_3FB9D1FFD36B,
            Self::SelfSignerKeysReadResolveV1 => RESPONSES_200_98AF693193CC,
            Self::SelfSpaceReadListV1 => RESPONSES_200_E26CBF9D92F2,
            Self::SelfStrandReadListV1 => RESPONSES_200_E26CBF9D92F2,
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
