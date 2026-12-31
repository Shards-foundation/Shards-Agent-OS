"""Real, isolated loopback integration: scheduled job -> MCP -> signed operator.

The trusted signing fixture exists ONLY in this test and holds ephemeral keys.
Production agents never receive signers, policy keys or operator API secrets.
"""
from __future__ import annotations

import importlib.util
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from shards_agent_os.scheduler import enqueue, run_once

DEPENDENCIES = all(importlib.util.find_spec(name) is not None for name in
                   ('shards_kernel', 'cryptography', 'mcp'))


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


@contextmanager
def _signed_operator(root: Path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from shards_kernel.integrations.auth import agent_token_kdf
    from shards_kernel.integrations.wire import permit_to_mapping
    from shards_kernel.issuer import sign_operator_policy, sign_v2_permit
    from shards_kernel.permits import PermitBuilder

    issuer = Ed25519PrivateKey.generate()
    policy_issuer = Ed25519PrivateKey.generate()
    pepper = secrets.token_urlsafe(48)
    alpha = 'agent-alpha.' + secrets.token_urlsafe(48)
    beta = 'agent-beta.' + secrets.token_urlsafe(48)
    port = free_port()
    config = {
        'version': 2,
        'kernel_id': 'agent-os-ci-local',
        'tools': ['echo', 'add'],
        'agents': [
            {'actor':'agent-alpha','token_scrypt':agent_token_kdf(alpha,pepper.encode()),'allowed_tools':['echo']},
            {'actor':'agent-beta','token_scrypt':agent_token_kdf(beta,pepper.encode()),'allowed_tools':['add']},
        ],
        'issuer_keys': [{
            'key_id':'permit-issuer','issuer':'operator',
            'public_key_hex':issuer.public_key().public_bytes_raw().hex(),
            'revoked':False,
        }],
        'audit_db':str(root/'kernel_audit.sqlite3'),
        'port':port,
    }
    policy_now = int(time.time()*1000)
    policy = sign_operator_policy(config, policy_issuer, revision=1,
                                  issued_at_ms=policy_now-60000, expires_at_ms=policy_now+600000)
    policy_file = root/'signed-operator.json'
    policy_file.write_text(json.dumps(policy))

    def mint(text: str, valid_until_ms: int) -> Path:
        permit = (
            PermitBuilder().issuer('operator').subject('agent-alpha')
            .jurisdiction('default').action('echo').params({'text':text})
            .max_executions(1).valid_from_ms(policy_now-30000).valid_until_ms(valid_until_ms)
            .proposal_hash('deferred-approval-' + text)
            .build_unsigned_v2(key_id='permit-issuer',audience='agent-os-ci-local')
        )
        signed = permit_to_mapping(sign_v2_permit(permit, issuer))
        path = root / f'private-permit-{text}.json'
        fd = os.open(path, os.O_CREAT|os.O_WRONLY|os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as stream:
            json.dump(signed, stream)
        return path

    operator_env = os.environ.copy()
    operator_env.update({
        'SHARDS_KERNEL_API_KEY':secrets.token_urlsafe(48),
        'SHARDS_KERNEL_AGENT_AUTH_PEPPER':pepper,
        'SHARDS_KERNEL_POLICY_PUBLIC_KEY_HEX':policy_issuer.public_key().public_bytes_raw().hex(),
    })
    proc = subprocess.Popen(
        [sys.executable,'-m','shards_kernel','serve','--config',str(policy_file)],
        env=operator_env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
    )
    try:
        healthy = False
        for _ in range(120):
            if proc.poll() is not None:
                break
            try:
                with urllib.request.urlopen(f'http://127.0.0.1:{port}/health',timeout=0.3) as resp:
                    if resp.status == 200 and json.loads(resp.read()).get('status') == 'healthy':
                        healthy = True
                        break
            except (OSError, ValueError, urllib.error.URLError):
                pass
            time.sleep(0.1)
        if not healthy:
            raise AssertionError('Signed kernel operator did not reach healthy state')
        yield port, int(time.time()*1000), alpha, mint
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=8)


@unittest.skipUnless(os.name == 'posix' and DEPENDENCIES, 'POSIX + kernel crypto and MCP extras required')
class LiveOperatorIntegration(unittest.TestCase):
    @staticmethod
    def _audit_denials(root: Path) -> list[str]:
        connection = sqlite3.connect(root/'kernel_audit.sqlite3')
        try:
            rows = connection.execute(
                "SELECT payload_json FROM audit_entries ORDER BY ledger_seq"
            ).fetchall()
        finally:
            connection.close()
        reasons: list[str] = []
        for (payload,) in rows:
            entry = json.loads(payload)
            if entry.get('decision') == 'DENY':
                reasons.extend(entry.get('permit_denial_reasons') or [])
        return reasons

    def test_real_signed_mcp_allow_then_replay_denial(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with _signed_operator(root) as (port, now, alpha, mint):
                permit_file = mint('scheduled-hello', now+120000)
                db = root/'jobs.sqlite3'

                def add():
                    return enqueue(db,run_at_ms=now-1000,port=port,tool='echo',
                                   arguments={'text':'scheduled-hello'},permit_file=str(permit_file),now_ms=now)

                with patch.dict(os.environ, {'SHARDS_KERNEL_AGENT_TOKEN': alpha}):
                    first_id = add()
                    first = run_once(db,job_id=first_id,now_ms=now,timeout_s=20)
                    self.assertEqual(first['job_id'],first_id)
                    self.assertEqual(first['status'],'SUCCEEDED',first)
                    self.assertEqual(first['receipt']['result'],'scheduled-hello')
                    # The second operation is a distinct job reusing the first
                    # permit. It MUST fail because the kernel consumed the nonce.
                    replay_id = add()
                    replay = run_once(db,job_id=replay_id,now_ms=now,timeout_s=20)
                    self.assertEqual(replay['status'],'DENIED',replay)

    def test_deferred_execution_enforces_permit_at_execution_time(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with _signed_operator(root) as (port, now, alpha, mint):
                db = root/'jobs.sqlite3'
                valid = mint('deferred-ok', now+120000)
                expiring = mint('deferred-expired', now+2500)
                mismatch = mint('deferred-mismatch', now+120000)

                def add(permit_file: Path, text: str):
                    return enqueue(db,run_at_ms=now,port=port,tool='echo',
                                   arguments={'text':text},permit_file=str(permit_file),now_ms=now)

                with patch.dict(os.environ, {'SHARDS_KERNEL_AGENT_TOKEN': alpha}):
                    # Enqueue the expiring job while its permit is still valid.
                    expiring_id = add(expiring, 'deferred-expired')
                    time.sleep(0.5)

                    # A deferred job executed later still succeeds inside validity.
                    valid_id = add(valid, 'deferred-ok')
                    valid_out = run_once(db,job_id=valid_id,now_ms=int(time.time()*1000),timeout_s=20)
                    self.assertEqual(valid_out['status'],'SUCCEEDED',valid_out)
                    self.assertEqual(valid_out['receipt']['result'],'deferred-ok')

                    # Reusing the consumed permit is refused at execution time.
                    replay_id = add(valid, 'deferred-ok')
                    replay_out = run_once(db,job_id=replay_id,now_ms=int(time.time()*1000),timeout_s=20)
                    self.assertEqual(replay_out['status'],'DENIED',replay_out)

                    # The job was enqueued before expiry and executes after it.
                    time.sleep(max(0, (now+3500-int(time.time()*1000))/1000))
                    expired_out = run_once(db,job_id=expiring_id,now_ms=int(time.time()*1000),timeout_s=20)
                    self.assertEqual(expired_out['status'],'DENIED',expired_out)

                    # The permit is bound to the exact call; other arguments are refused.
                    mismatch_id = add(mismatch, 'other-text')
                    mismatch_out = run_once(db,job_id=mismatch_id,now_ms=int(time.time()*1000),timeout_s=20)
                    self.assertEqual(mismatch_out['status'],'DENIED',mismatch_out)

                    # The kernel audit names the reason for each denial.
                    reasons = self._audit_denials(root)
                    self.assertIn('REPLAY_DETECTED', reasons)
                    self.assertIn('EXPIRED', reasons)
                    self.assertIn('PARAMS_MISMATCH', reasons)


if __name__=='__main__':
    unittest.main()
