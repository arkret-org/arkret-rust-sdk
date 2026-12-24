#!/usr/bin/env python3
"""Independently regenerate SDK-only canonical/signature fixtures with public test keys."""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def digest(value):
    return 'sha256:' + hashlib.sha256(value).hexdigest()


def authority(data):
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([n]) * 32) for n in (1, 2)]
    commit, handoff = data['commit'], data['handoff']
    commit['governance_generation'] = str(commit['governance_generation'])
    commit_core = {k: v for k, v in commit.items() if k not in ('commit_id', 'signature')}
    commit['commit_id'] = 'ak:stream_commit:' + b64(b'\x01' + hashlib.sha256(canonical(commit_core)).digest())
    handoff['change_commit_id'] = commit['commit_id']
    # Fixed known-answer test commitment. This fixture authenticates a
    # detached handoff object only, not a transferable private manifest.
    handoff['private_state_digest'] = digest(b'arkret-sdk-handoff-private-state-kat-v1')
    handoff['mls_admission_floor_at'] = handoff['old_authority_signature']['created_at']
    for member in ('from_generation', 'to_generation'):
        handoff[member] = str(handoff[member])
    proof_members = ('old_authority_signature', 'new_authority_acceptance_signature')
    core = {k: v for k, v in handoff.items() if k not in ('handoff_id', *proof_members)}
    handoff['handoff_id'] = 'ak:realm_authority_handoff:' + b64(b'\x01' + hashlib.sha256(canonical(core)).digest())
    for body, members, contexts, selected_keys, transcripts in (
        (
            commit,
            ('signature',),
            ('ak.stream_commit_signature.v1',),
            keys[:1],
            ('commit_signing_b64',),
        ),
        (
            handoff,
            proof_members,
            (
                'ak.realm_authority_handoff_old_signature.v1',
                'ak.realm_authority_handoff_new_acceptance_signature.v1',
            ),
            keys,
            ('handoff_old_signing_b64', 'handoff_new_signing_b64'),
        ),
    ):
        unsigned = commit_core if body is commit else core
        for member, context, key, transcript in zip(members, contexts, selected_keys, transcripts):
            proof = body[member]
            binding = {
                'context': context,
                'created_at': proof['created_at'],
                'signature_algorithm': 'Ed25519',
                'signed_digest': digest(canonical(unsigned)),
                'verification_method': proof['verification_method'],
            }
            signing = context.encode() + b'\n' + canonical(binding)
            body[member] = {
                'verification_method': proof['verification_method'],
                'created_at': proof['created_at'],
                'signature': b64(key.sign(signing)),
            }
            data[transcript] = b64(signing)
    data['commit_canonical_b64'] = b64(canonical(commit))
    data['handoff_canonical_b64'] = b64(canonical(handoff))
    for name, key in zip(('old', 'new'), keys):
        data[name + '_public_key_b64'] = b64(key.public_key().public_bytes_raw())
    data['public_test_seed_hex'] = {'old': '01' * 32, 'new': '02' * 32}
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    for relative, build in (
        ('crates/test-kit/fixtures/authority-object-canonical.json', authority),
    ):
        path = ROOT / relative
        rendered = json.dumps(build(json.loads(path.read_text(encoding='utf-8'))), ensure_ascii=False, indent=2) + '\n'
        if args.check:
            if path.read_text(encoding='utf-8') != rendered:
                raise SystemExit('independent wire KAT drift: ' + relative)
        else:
            path.write_text(rendered, encoding='utf-8', newline='\n')
        print(relative + ': exact')


if __name__ == '__main__':
    main()
