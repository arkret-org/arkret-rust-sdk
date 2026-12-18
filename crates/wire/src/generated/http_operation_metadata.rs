// @generated; do not edit by hand.
// Generator: tools/generate-http-operation-metadata.py
// Input: registry/contract-registry.json
// Input: openapi/arkret-service-api.openapi.yaml
// Entries: operations=188, response_shapes=38, default_responses=3, idempotency_carriers=32

// Used by:
// - ak.peer.realm_join.read.bootstrap.v1
const RESPONSES_200_0CADCD2E9F54: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_14B775DE0C52: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.root.identity.organization_registration.command.ensure.v1
const RESPONSES_200_18A6CC0E7023: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_206_DC30AD257CE8: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
// - ak.self.blob.resource.head.v1
const RESPONSES_200_2BE7C95CE532: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    ok_empty(500),
    ok_empty(503),
];

// Used by:
// - ak.gate.account.device_pairing.command.approve.v1
// - ak.root.identity.service_registration.command.ensure.v1
const RESPONSES_200_3CB9BC3F9D46: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_415481F2CC71: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.recovery_session.proof.command.submit.v1
const RESPONSES_200_43976E8DB249: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(501),
    problem(503),
];

// Used by:
// - ak.self.account.current_principal.resource.get.v1
const RESPONSES_200_4477E2C53C0E: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    problem(404),
    problem(413),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.invite_locator.command.issue.v1
const RESPONSES_200_46AEF6D9B423: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.root.identity.organization_registration.command.prepare.v1
// - ak.root.identity.organization_registration.command.revoke.v1
// - ak.root.identity.service_registration.read.resolve.v1
const RESPONSES_200_4EF533CA1536: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_5FEB59CD9895: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_6487B400EFD2: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.open.service.resolution.resource.get.v1
const RESPONSES_200_69B796869C6A: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_6BCB2B39477E: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_7E2E7BE59986: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.root.identity.document.read.resolve.v1
// - ak.root.identity.log.read.list.v1
const RESPONSES_200_7EC77E1FE10D: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_840F79C5E45B: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.realm_stream.read.list.v1
const RESPONSES_200_909B793ED35A: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.root.identity.organization_registration.resource.get.v1
const RESPONSES_200_BA1A7960BE3C: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    problem(404),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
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
const RESPONSES_200_BCF45729AE23: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.events.command.submit.v1
const RESPONSES_200_BD1C04BDCA18: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(501),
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
const RESPONSES_200_C09FC39360B1: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(401),
    problem(403),
    problem(404),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.identity.resolution_audit.read.list.v1
const RESPONSES_200_C0BD7E805561: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.account.stream.subscribe.v1
// - ak.self.committed_event.stream.subscribe.v1
const RESPONSES_200_CB0F9E510787: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.blob.command.upload.v1
const RESPONSES_200_D36984DCC3EC: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.peer.events.command.submit.v1
// - ak.self.realm_join.command.prepare.v1
const RESPONSES_200_D3708087125E: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(501),
    problem(503),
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
const RESPONSES_200_D812ED261364: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.edge.applet.ghost.read.resolve.v1
// - ak.self.committed_event.resource.get.v1
const RESPONSES_200_DB815594730B: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(404),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
    problem(500),
    problem(503),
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
const RESPONSES_200_DDEC8FFA472A: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    problem(410),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.self.keys.backups.read.list.v1
const RESPONSES_200_F049E1453C5D: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.open.principal.resolution.resource.get.v1
const RESPONSES_200_F61D4826F5B0: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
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
const RESPONSES_200_FB70DC984ABB: &[HttpResponseDescriptor] = &[
    ok_empty(200),
    problem(400),
    problem(401),
    problem(403),
    HttpResponseDescriptor {
        status: 429,
        problem_body: true,
        headers: &["Retry-After"],
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.edge.push.device_registration.command.unregister.v1
const RESPONSES_204_40279AFA8980: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

// Used by:
// - ak.peer.signal.command.relay.v1
const RESPONSES_204_DFE7BB19516C: &[HttpResponseDescriptor] = &[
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
        required_headers: &[],
    },
    problem(500),
    problem(503),
];

impl ServiceOperationId {
    /// Explicit HTTP response shapes and headers from the published OpenAPI binding.
    pub fn http_responses(self) -> &'static [HttpResponseDescriptor] {
        match self {
            Self::EdgeAppletActorReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::EdgeAppletAuthorityMaterialReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::EdgeAppletConfigurationCommandExecuteV1 => RESPONSES_200_6487B400EFD2,
            Self::EdgeAppletGhostReadResolveV1 => RESPONSES_200_DB815594730B,
            Self::EdgeAppletProtocolResourceGetV1 => RESPONSES_200_26B4122F2EAB,
            Self::EdgeAppletReadDescribeV1 => RESPONSES_200_26B4122F2EAB,
            Self::EdgeAppletReadPingV1 => RESPONSES_200_14B775DE0C52,
            Self::EdgeAppletRealmReadResolveV1 => RESPONSES_200_14B775DE0C52,
            Self::EdgeAppletThirdPartyLocationReadResolveV1 => RESPONSES_200_FB70DC984ABB,
            Self::EdgeAppletTransactionCommandSubmitV1 => RESPONSES_200_840F79C5E45B,
            Self::EdgePushCommandNotifyV1 => RESPONSES_200_6487B400EFD2,
            Self::EdgePushDeviceRegistrationCommandRegisterV1 => RESPONSES_200_D812ED261364,
            Self::EdgePushDeviceRegistrationCommandUnregisterV1 => RESPONSES_204_40279AFA8980,
            Self::EdgePushRegistrationCommandApplyV1 => RESPONSES_200_840F79C5E45B,
            Self::FindDirectoryReadDescribeV1 => RESPONSES_200_26B4122F2EAB,
            Self::FindDirectoryRealmReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::FindDirectoryRealmReadSearchV1 => RESPONSES_200_415481F2CC71,
            Self::GateAccountAuthenticationHandoffExchangeCreateV1 => RESPONSES_200_840F79C5E45B,
            Self::GateAccountCommandLogoutV1 => RESPONSES_200_D812ED261364,
            Self::GateAccountCommandRegisterV1 => RESPONSES_200_840F79C5E45B,
            Self::GateAccountDevicePairingCommandApproveV1 => RESPONSES_200_3CB9BC3F9D46,
            Self::GateAccountDevicePairingCommandClaimCodeV1 => RESPONSES_200_7E2E7BE59986,
            Self::GateAccountDevicePairingCommandConfirmV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::GateAccountDevicePairingCommandCreateV1 => RESPONSES_200_840F79C5E45B,
            Self::GateAccountDevicePairingCommandProposeV1 => RESPONSES_200_7E2E7BE59986,
            Self::GateAccountErasureRequestCommandCreateV1 => RESPONSES_200_840F79C5E45B,
            Self::GateAccountIdentityCreationCommandAbandonV1 => RESPONSES_200_840F79C5E45B,
            Self::GateAccountReadOnboardingV1 => RESPONSES_200_14B775DE0C52,
            Self::GateAccountRecoveryCompletionGrantCommandIssueV1 => RESPONSES_200_840F79C5E45B,
            Self::GateAccountRecoveryPolicyApprovalCommandIssueV1 => RESPONSES_200_D812ED261364,
            Self::GateAccountSecurityRotationApprovalCommandIssueV1 => RESPONSES_200_D812ED261364,
            Self::GateAccountSessionGrantCommandIssueV1 => RESPONSES_200_5FEB59CD9895,
            Self::GateAccountSessionGrantCommandRefreshV1 => RESPONSES_200_5FEB59CD9895,
            Self::GateAccountSessionGrantCommandRevokeV1 => RESPONSES_200_6487B400EFD2,
            Self::OpenDevicePairingReadResolveV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::OpenDevicePairingReadStatusV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::OpenInviteLocatorReadResolveV1 => RESPONSES_200_634930196995,
            Self::OpenMimiIdentifierReadLookupV1 => RESPONSES_200_D812ED261364,
            Self::OpenMimiProviderDirectoryResourceGetV1 => RESPONSES_200_26B4122F2EAB,
            Self::OpenPrincipalResolutionResourceGetV1 => RESPONSES_200_F61D4826F5B0,
            Self::OpenRealmAuthorityBundleReadResolveV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::OpenServiceResolutionResourceGetV1 => RESPONSES_200_69B796869C6A,
            Self::PeerAccountStatusCommandSubmitV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerAccountStatusReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::PeerAppletConfigurationCommandSubmitV1 => RESPONSES_200_6487B400EFD2,
            Self::PeerCallInvitationCommandRelayV1 => RESPONSES_200_D812ED261364,
            Self::PeerCallInvitationAdmissionReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::PeerCallMediaTokenExchangeIssueV1 => RESPONSES_200_D812ED261364,
            Self::PeerCommittedEventReadScanV1 => RESPONSES_200_D812ED261364,
            Self::PeerConsentCommandProxyV1 => RESPONSES_200_7E2E7BE59986,
            Self::PeerConsentCommandRequestV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerConsentEffectCommandPublishV1 => RESPONSES_200_7E2E7BE59986,
            Self::PeerConsentReadCurrentV1 => RESPONSES_200_D812ED261364,
            Self::PeerContactCommandSubmitV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerCurrentStateReadExactV1 => RESPONSES_200_7E2E7BE59986,
            Self::PeerErasureReceiptCommandSubmitV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerErasureReceiptResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::PeerEventsCommandSubmitV1 => RESPONSES_200_D3708087125E,
            Self::PeerInvitesCommandSubmitV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerKeysKeypackageClaimReadResolveV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerKeysKeypackagesCommandClaimV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerKeysReadLookupV1 => RESPONSES_200_D812ED261364,
            Self::PeerMimiConsentCommandRequestV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerMimiConsentCommandUpdateV1 => RESPONSES_200_7E2E7BE59986,
            Self::PeerMimiKeyMaterialExchangeRequestV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerMimiMediaCommandProxyDownloadV1 => RESPONSES_200_D812ED261364,
            Self::PeerMimiMessageCommandSubmitV1 => RESPONSES_200_D812ED261364,
            Self::PeerMimiStrandCommandNotifyV1 => RESPONSES_200_D812ED261364,
            Self::PeerMimiStrandCommandUpdateV1 => RESPONSES_200_D812ED261364,
            Self::PeerMlsClaimFinalityReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::PeerMlsGroupStateMaterialReadResolveV1 => RESPONSES_200_6487B400EFD2,
            Self::PeerMlsRecoveryScopeCommandReconcileV1 => RESPONSES_200_6487B400EFD2,
            Self::PeerMlsRemovalTargetReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::PeerMlsRosterAuthorityReadResolveV1 => RESPONSES_200_BCF45729AE23,
            Self::PeerRealmActorMaterialReadResolveV1 => RESPONSES_200_6487B400EFD2,
            Self::PeerRealmAuthorityCommandHandoffV1 => RESPONSES_200_840F79C5E45B,
            Self::PeerRealmJoinReadBootstrapV1 => RESPONSES_200_0CADCD2E9F54,
            Self::PeerRealmJoinReadPreviewV1 => RESPONSES_200_7E2E7BE59986,
            Self::PeerSignalCommandRelayV1 => RESPONSES_204_DFE7BB19516C,
            Self::RootIdentityDidOperationCommandSubmitV1 => RESPONSES_200_840F79C5E45B,
            Self::RootIdentityDocumentReadResolveV1 => RESPONSES_200_7EC77E1FE10D,
            Self::RootIdentityLogReadListV1 => RESPONSES_200_7EC77E1FE10D,
            Self::RootIdentityOrganizationRegistrationCommandEnsureV1 => RESPONSES_200_18A6CC0E7023,
            Self::RootIdentityOrganizationRegistrationCommandPrepareV1 => {
                RESPONSES_200_4EF533CA1536
            }
            Self::RootIdentityOrganizationRegistrationCommandRevokeV1 => RESPONSES_200_4EF533CA1536,
            Self::RootIdentityOrganizationRegistrationResourceGetV1 => RESPONSES_200_BA1A7960BE3C,
            Self::RootIdentityReadDescribeV1 => RESPONSES_200_26B4122F2EAB,
            Self::RootIdentityReadResolveV1 => RESPONSES_200_BCF45729AE23,
            Self::RootIdentityReceiptReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::RootIdentityServiceRegistrationCommandEnsureV1 => RESPONSES_200_3CB9BC3F9D46,
            Self::RootIdentityServiceRegistrationReadResolveV1 => RESPONSES_200_4EF533CA1536,
            Self::SelfAccountCurrentPrincipalResourceGetV1 => RESPONSES_200_4477E2C53C0E,
            Self::SelfAccountReadViewerV1 => RESPONSES_200_14B775DE0C52,
            Self::SelfAccountStreamSubscribeV1 => RESPONSES_200_CB0F9E510787,
            Self::SelfAccountDataReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfAccountDataResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::SelfActorPrivateEventsCommandSubmitV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfActorProfileReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfAgentCommandProvisionV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfAgentParticipationResourceGetV1 => RESPONSES_200_14B775DE0C52,
            Self::SelfAgentReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfAgentResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::SelfAppletCommandInstallV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfAppletCommandRevokeV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfAppletConfigurationCommandSubmitV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfAppletInstallReadPreviewV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfAppletRevokeReadPreviewV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfAuthzEffectiveGrantReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::SelfBlobCommandPresignV1 => RESPONSES_200_BCF45729AE23,
            Self::SelfBlobCommandUploadV1 => RESPONSES_200_D36984DCC3EC,
            Self::SelfBlobResourceGetV1 => RESPONSES_200_206_DC30AD257CE8,
            Self::SelfBlobResourceHeadV1 => RESPONSES_200_2BE7C95CE532,
            Self::SelfCallInvitationCommandSendV1 => RESPONSES_200_D812ED261364,
            Self::SelfCallMediaTokenExchangeIssueV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfCommittedEventDeliveryStatusResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::SelfCommittedEventReadScanV1 => RESPONSES_200_D812ED261364,
            Self::SelfCommittedEventResourceGetV1 => RESPONSES_200_DB815594730B,
            Self::SelfCommittedEventStreamSubscribeV1 => RESPONSES_200_CB0F9E510787,
            Self::SelfConsentCommandRequestV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfConsentReadCurrentV1 => RESPONSES_200_D812ED261364,
            Self::SelfConsentReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfContactCommandRejectV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfContactCommandRequestV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfContactCommandRespondV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfContactCommandTombstoneV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfContactPrestateReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::SelfContactReadListV1 => RESPONSES_200_FB70DC984ABB,
            Self::SelfContactScopeCommandUpdateV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfCurrentStateReadExactV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfDeviceMessagesCommandAckV1 => RESPONSES_200_D812ED261364,
            Self::SelfDeviceMessagesCommandSendV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfDeviceMessagesReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfDirectConversationReadResolveV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfEndpointReconfirmationCommandExchangeV1 => RESPONSES_200_1E9BB44A0AD9,
            Self::SelfEndpointReconfirmationCommandRegisterV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfEventsCommandSubmitV1 => RESPONSES_200_BD1C04BDCA18,
            Self::SelfIdentityResolutionAuditReadListV1 => RESPONSES_200_C0BD7E805561,
            Self::SelfInviteLocatorCommandIssueV1 => RESPONSES_200_46AEF6D9B423,
            Self::SelfInviteLocatorCommandRevokeV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfInviteReceivePolicyResourceGetV1 => RESPONSES_200_14B775DE0C52,
            Self::SelfInviteReceivePolicyResourceReplaceV1 => RESPONSES_200_D812ED261364,
            Self::SelfInvitesCommandDispatchV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfKeysBackupDeleteChallengeCommandIssueV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfKeysBackupUnlockChallengeCommandIssueV1 => RESPONSES_200_D812ED261364,
            Self::SelfKeysBackupsCommandEraseV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfKeysBackupsCommandUnlockV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfKeysBackupsReadListV1 => RESPONSES_200_F049E1453C5D,
            Self::SelfKeysBackupsResourceReplaceV1 => RESPONSES_200_D812ED261364,
            Self::SelfKeysKeypackageClaimReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfKeysKeypackageDisposalReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::SelfKeysKeypackagesCommandClaimV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfKeysKeypackagesCommandConsumeV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfKeysKeypackagesCommandRevokeV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfKeysKeypackagesCommandUploadV1 => RESPONSES_200_D812ED261364,
            Self::SelfKeysReadLookupV1 => RESPONSES_200_D812ED261364,
            Self::SelfMediaServiceBindingReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfMlsContentRecoveryResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::SelfMlsGroupStateMaterialReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfMlsJoinReceiptCommandIssueV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfMlsRecoveryScopeCommandReconcileV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfMlsRemovalTargetReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfMlsRosterAuthorityReadResolveV1 => RESPONSES_200_BCF45729AE23,
            Self::SelfReadCursorReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfRealmActorMaterialReadResolveV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfRealmJoinCommandPrepareV1 => RESPONSES_200_D3708087125E,
            Self::SelfRealmJoinReadPreviewV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfRealmLinkReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfRealmOrganizationReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfRealmStateSnapshotHeadReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::SelfRealmStateSnapshotResourceGetV1 => RESPONSES_200_FB70DC984ABB,
            Self::SelfRealmStreamReadListV1 => RESPONSES_200_909B793ED35A,
            Self::SelfRecoveryPolicyResourceGetV1 => RESPONSES_200_FB70DC984ABB,
            Self::SelfRecoverySessionCommandCreateV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfRecoverySessionProofCommandSubmitV1 => RESPONSES_200_43976E8DB249,
            Self::SelfRecoverySessionResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::SelfRtcIceConfigurationReadResolveV1 => RESPONSES_200_D812ED261364,
            Self::SelfSecurityTransactionCommandContinueV1 => RESPONSES_200_6487B400EFD2,
            Self::SelfSecurityTransactionCommandCreateV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfSecurityTransactionResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::SelfSidecarCommandEnsureV1 => RESPONSES_200_840F79C5E45B,
            Self::SelfSidecarReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfSidecarResourceGetV1 => RESPONSES_200_C09FC39360B1,
            Self::SelfSignalCommandSendV1 => RESPONSES_200_D812ED261364,
            Self::SelfSignalStreamSubscribeV1 => RESPONSES_200_14B775DE0C52,
            Self::SelfSignerKeysReadResolveV1 => RESPONSES_200_7E2E7BE59986,
            Self::SelfSpaceReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::SelfStrandReadListV1 => RESPONSES_200_DDEC8FFA472A,
            Self::ServerReadDescribeV1 => RESPONSES_200_6BCB2B39477E,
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
