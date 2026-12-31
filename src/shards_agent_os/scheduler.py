"""Persistent, fail-closed one-shot scheduler for Shards-Kernel's local MCP client."""

from __future__ import annotations

import json
import math
import os
import re
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Mapping

from .storage import open_db as _connect

STATES = frozenset({"PENDING", "RUNNING", "SUCCEEDED", "DENIED", "UNKNOWN", "CANCELLED"})


@dataclass(frozen=True)
class Job:
    job_id: str
    run_at_ms: int
    port: int
    tool: str
    arguments: dict
    permit_file: str
    status: str


def _validate_job(tool: str, arguments: dict, port: int, permit_file: str) -> None:
    if tool not in {"echo", "add"} or type(arguments) is not dict:
        raise ValueError("Only echo/add with exact argument schemas are supported")
    if tool == "echo":
        if set(arguments) != {"text"} or type(arguments["text"]) is not str:
            raise ValueError("echo requires exactly {'text': str}")
    else:
        if set(arguments) != {"a", "b"} or any(type(arguments[k]) not in (int, float) or not math.isfinite(arguments[k]) for k in ("a", "b")):
            raise ValueError("add requires exactly two finite numbers")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid loopback operator port")
    if not isinstance(permit_file, str) or not os.path.isabs(permit_file):
        raise ValueError("An absolute, independently issued permit file path is required")
    # Do not open or copy permits into the job store. The kernel CLI enforces
    # ownership, symlink and 0600 checks immediately before use.
    if len(json.dumps(arguments, allow_nan=False)) > 4096:
        raise ValueError("Arguments exceed the first-release size limit")


def enqueue(
    db_path: str | os.PathLike[str], *, run_at_ms: int, port: int, tool: str,
    arguments: dict, permit_file: str, now_ms: int | None = None,
    job_id: str | None = None,
) -> str:
    _validate_job(tool, arguments, port, permit_file)
    if type(run_at_ms) is not int or run_at_ms < 0:
        raise ValueError("run_at_ms must be a non-negative integer")
    if job_id is None:
        job_id = uuid.uuid4().hex
    elif type(job_id) is not str or re.fullmatch(r"[0-9a-f]{32}", job_id) is None:
        raise ValueError("job_id must be 32 lowercase hex characters")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    with _connect(db_path) as conn:
        conn.execute(
            """INSERT INTO jobs (job_id, run_at_ms, port, tool, arguments_json,
            permit_file, status, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?)""",
            (job_id, run_at_ms, port, tool,
             json.dumps(arguments, sort_keys=True, separators=(",", ":"), allow_nan=False),
             permit_file, now),
        )
    return job_id


def list_jobs(db_path: str | os.PathLike[str]) -> list[dict]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT job_id, run_at_ms, tool, status, result_json FROM jobs ORDER BY run_at_ms, job_id"
        ).fetchall()
        return [dict(row) for row in rows]


def cancel_pending(db_path: str | os.PathLike[str], job_id: str) -> bool:
    """Cancel only PENDING. A RUNNING process may already have effects."""
    with _connect(db_path) as conn:
        result = conn.execute(
            "UPDATE jobs SET status='CANCELLED', finished_at_ms=? WHERE job_id=? AND status='PENDING'",
            (int(time.time() * 1000), job_id),
        )
        return result.rowcount == 1



def _kernel_child_env(
    parent_env: Mapping[str, str] | None = None, *, executable: str | None = None,
) -> dict[str, str]:
    """Pass only the agent bearer and trusted interpreter runtime variables.

    On Android, Termux uses its official termux-exec preload to execute app
    binaries. Dropping it can cause PermissionError (Errno 13). Never pass a
    caller-controlled preload or any operator/issuer credentials to MCP.
    """
    source = os.environ if parent_env is None else parent_env
    env = {key: source[key] for key in (
        "SHARDS_KERNEL_AGENT_TOKEN", "PATH", "HOME",
        "VIRTUAL_ENV", "LANG", "LC_ALL", "SYSTEMROOT",
    ) if key in source}

    prefix = source.get("TERMUX__PREFIX") or source.get("PREFIX")
    if not isinstance(prefix, str) or not re.fullmatch(
        r"/data/(?:data|user/0)/com\.termux/files/usr", prefix
    ):
        return env
    python_path = os.path.realpath(sys.executable if executable is None else executable)
    real_prefix = os.path.realpath(prefix)
    if not python_path.startswith(real_prefix.rstrip("/") + "/bin/"):
        return env

    # Admit ONLY the official Termux execution shim; never arbitrary libraries,
    # colon-separated preload chains or caller-supplied library locations.
    preload = source.get("LD_PRELOAD")
    if preload in {
        prefix + "/lib/libtermux-exec.so",
        prefix + "/lib/libtermux-exec-ld-preload.so",
    }:
        env["LD_PRELOAD"] = preload
    if source.get("TMPDIR") == prefix + "/tmp":
        env["TMPDIR"] = source["TMPDIR"]
    return env


def _invoke_kernel(job: Job, timeout_s: float) -> tuple[int, str]:
    """Use the installed kernel CLI; never construct a permit or use shell=True."""
    args = [
        sys.executable, "-m", "shards_kernel", "mcp-call",
        "--port", str(job.port), "--tool", job.tool,
        "--arguments-json", json.dumps(job.arguments, sort_keys=True, separators=(",", ":")),
        "--permit-file", job.permit_file,
    ]
    # A narrow, validated Termux shim is needed on Android; signing and
    # operator credentials never cross into the MCP child process.
    env = _kernel_child_env()
    completed = subprocess.run(
        args, capture_output=True, text=True, timeout=timeout_s,
        check=False, env=env,
    )
    return completed.returncode, completed.stdout


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate receipt key')
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> None:
    raise ValueError('Non-finite JSON constant')


def _matches_result(tool: str, arguments: dict, result: object) -> bool:
    """Exact-call result check for the reference kernel tools."""
    if tool == "echo":
        return type(result) is str and result == arguments["text"]
    if tool == "add":
        return (type(result) in (int, float) and math.isfinite(result)
                and result == arguments["a"] + arguments["b"])
    return True


def _result_state(job: Job, returncode: int, stdout: str) -> tuple[str, dict]:
    if len(stdout.encode("utf-8")) > 65536:
        return "UNKNOWN", {"error": "Oversized or unverified kernel receipt"}
    try:
        receipt = json.loads(stdout, object_pairs_hook=_unique_json_pairs,
                             parse_constant=_reject_json_constant)
        if type(receipt) is not dict:
            raise ValueError("Invalid receipt")
    except (ValueError, TypeError):
        return "UNKNOWN", {"error": "Invalid or missing kernel receipt"}
    if returncode == 2 and receipt.get("decision") == "DENY":
        return "DENIED", {"decision": "DENY"}
    if returncode == 0 and receipt.get("decision") == "ALLOW":
        request_id = receipt.get("request_id")
        result = receipt.get("result")
        if not isinstance(request_id, str) or re.fullmatch(r"mcp-relay-[0-9a-f]{32}", request_id) is None:
            return "UNKNOWN", {"error": "Uncorrelated ALLOW receipt"}
        if job.tool == "echo" and not _matches_result(job.tool, job.arguments, result):
            return "UNKNOWN", {"error": "Invalid or mismatched echo result"}
        if job.tool == "add" and not _matches_result(job.tool, job.arguments, result):
            return "UNKNOWN", {"error": "Invalid or mismatched add result"}
        return "SUCCEEDED", {"decision": "ALLOW", "request_id": request_id, "result": result}
    return "UNKNOWN", {"error": "Unverified execution outcome"}


def persisted_receipt(db_path: str | os.PathLike[str], *, job_id: str) -> dict | None:
    """Return a verified receipt for one terminal job, or ``None``.

    A targeted claim can lose to another worker. The originating turn may
    report a terminal outcome only from a well-formed receipt whose decision
    and exact result match the durable job. A missing, malformed or mismatched
    receipt returns ``None`` so the caller stays UNKNOWN.
    """
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT status, tool, arguments_json, result_json FROM jobs WHERE job_id=?",
            (job_id,),
        ).fetchone()
    if row is None or row["result_json"] is None:
        return None
    try:
        receipt = json.loads(row["result_json"], object_pairs_hook=_unique_json_pairs,
                             parse_constant=_reject_json_constant)
        arguments = json.loads(row["arguments_json"])
        if type(receipt) is not dict or type(arguments) is not dict:
            return None
    except (ValueError, TypeError):
        return None
    if row["status"] == "SUCCEEDED":
        request_id = receipt.get("request_id")
        result = receipt.get("result")
        if receipt.get("decision") != "ALLOW":
            return None
        if not isinstance(request_id, str) or re.fullmatch(r"mcp-relay-[0-9a-f]{32}", request_id) is None:
            return None
        if not _matches_result(row["tool"], arguments, result):
            return None
        return {"decision": "ALLOW", "request_id": request_id, "result": result}
    if row["status"] == "DENIED":
        if receipt.get("decision") != "DENY":
            return None
        return {"decision": "DENY"}
    return None


def run_once(
    db_path: str | os.PathLike[str], *, now_ms: int | None = None, timeout_s: float = 30.0,
    runner: Callable[[Job, float], tuple[int, str]] = _invoke_kernel,
    max_running: int = 1, job_id: str | None = None,
) -> dict | None:
    """Atomically claim the requested due job (or the oldest due job); never auto-retry RUNNING/UNKNOWN jobs.

    If this process crashes after claim, RUNNING remains visible for manual
    reconciliation. A timeout does not prove the operator stopped executing.
    """
    if type(timeout_s) not in (int, float) or timeout_s <= 0 or not math.isfinite(timeout_s):
        raise ValueError("timeout_s must be positive and finite")
    if type(max_running) is not int or max_running < 1 or max_running > 64:
        raise ValueError("max_running must be an integer between 1 and 64")
    now = int(time.time() * 1000) if now_ms is None else now_ms
    conn = _connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        # The local operator HALT latch and the running quota are checked in
        # the same write transaction as the claim. A crash leaves RUNNING
        # jobs occupying capacity until an operator reconciles them.
        control = conn.execute("SELECT halted FROM control WHERE singleton=1").fetchone()
        if control["halted"]:
            conn.commit()
            return None
        running = conn.execute(
            "SELECT (SELECT COUNT(*) FROM jobs WHERE status='RUNNING') + "
            "(SELECT COUNT(*) FROM sandbox_jobs WHERE status='RUNNING')"
        ).fetchone()[0]
        if running >= max_running:
            conn.commit()
            return None
        if job_id is None:
            row = conn.execute(
                "SELECT * FROM jobs WHERE status='PENDING' AND run_at_ms <= ? "
                "ORDER BY run_at_ms, job_id LIMIT 1",
                (now,),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM jobs WHERE status='PENDING' AND run_at_ms <= ? AND job_id = ?",
                (now, job_id),
            ).fetchone()
        if row is None:
            conn.commit()
            return None
        conn.execute("UPDATE jobs SET status='RUNNING', started_at_ms=? WHERE job_id=? AND status='PENDING'", (now, row["job_id"]))
        conn.commit()
        job = Job(
            job_id=row["job_id"], run_at_ms=row["run_at_ms"], port=row["port"],
            tool=row["tool"], arguments=json.loads(row["arguments_json"]),
            permit_file=row["permit_file"], status="RUNNING",
        )
        try:
            returncode, output = runner(job, timeout_s)
            status, result = _result_state(job, returncode, output)
        except Exception:
            # Do not automatically retry: the call may have reached the operator.
            status, result = "UNKNOWN", {"error": "Execution outcome uncertain"}
        conn.execute(
            "UPDATE jobs SET status=?, result_json=?, finished_at_ms=? WHERE job_id=? AND status='RUNNING'",
            (status, json.dumps(result, sort_keys=True), int(time.time() * 1000), job.job_id),
        )
        conn.commit()
        return {"job_id": job.job_id, "status": status, "receipt": result}
    finally:
        conn.close()


def reconcile_unknown(db_path: str | os.PathLike[str], job_id: str, incident_id: str) -> bool:
    """Classify a stuck RUNNING job as UNKNOWN, never retryable.

    This does not verify kernel evidence or prove that work has stopped.
    A trusted operator must verify both out of band before recovering capacity.
    """
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{2,79}', incident_id):
        raise ValueError('Provide a 3..80 character incident reference')
    if not re.fullmatch(r'[0-9a-f]{32}', job_id):
        raise ValueError('Invalid job ID')
    result = json.dumps({'error':'Operator moved RUNNING to UNKNOWN', 'incident_id':incident_id})
    with _connect(db_path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        return conn.execute(
            "UPDATE jobs SET status='UNKNOWN',result_json=?,finished_at_ms=? WHERE job_id=? AND status='RUNNING'",
            (result,int(time.time()*1000),job_id)
        ).rowcount == 1
