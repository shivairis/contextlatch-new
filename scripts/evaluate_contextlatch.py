"""Measure active ContextLatch loopback API latency with temporary state.

This is an end-to-end local software measurement only. It is not a security,
browser-network, attack-detection, or production-capacity evaluation.
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import platform
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.cookiejar import CookieJar
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _percentile(samples, fraction):
    ordered = sorted(samples)
    index = max(0, min(len(ordered) - 1, int((len(ordered) - 1) * fraction + 0.5)))
    return ordered[index]


def _totp_code(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int(time.time() // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "{:06d}".format(number % 1_000_000)


def _request(opener, origin, path, method="GET", payload=None, headers=None):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        origin + path,
        data=data,
        headers={"Content-Type": "application/json", **(headers or {})},
        method=method,
    )
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def _require_success(opener, origin, path, method="GET", payload=None, headers=None):
    status, body = _request(opener, origin, path, method, payload, headers)
    if not 200 <= status < 300:
        raise RuntimeError("{} returned HTTP {}: {}".format(path, status, body.decode("utf-8", "replace")))
    return json.loads(body) if body else {}


def _package_version(name):
    try:
        return version(name)
    except PackageNotFoundError:
        return "not installed"


def _measure(request_count):
    with tempfile.TemporaryDirectory(prefix="contextlatch-evaluation-") as directory:
        database = Path(directory) / "evaluation.sqlite3"
        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        username = "evaluation-" + secrets.token_hex(4)
        password = secrets.token_urlsafe(24)
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]

        environment = os.environ.copy()
        environment.update({
            "CONTEXTLATCH_ENV": "local",
            "CONTEXTLATCH_INSTANCE": directory,
            "CONTEXTLATCH_DATABASE": str(database),
            "CONTEXTLATCH_SECRET_KEY": secrets.token_urlsafe(48),
            "CONTEXTLATCH_USERNAME": username,
            "CONTEXTLATCH_PASSWORD": password,
            "CONTEXTLATCH_TOTP_SECRET": secret,
        })
        server = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "backend.main:app",
                "--host", "127.0.0.1", "--port", str(port),
                "--no-proxy-headers",
            ],
            cwd=str(PROJECT_ROOT),
            env=environment,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        origin = "http://127.0.0.1:{}".format(port)
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(CookieJar())
        )
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    raise RuntimeError("Temporary ContextLatch server exited during startup.")
                try:
                    status, _ = _request(opener, origin, "/api/health")
                    if status == 200:
                        break
                except (OSError, urllib.error.URLError):
                    time.sleep(0.1)
            else:
                raise RuntimeError("Temporary ContextLatch server did not become ready.")

            password_result = _require_success(
                opener,
                origin,
                "/api/auth/password",
                method="POST",
                payload={"username": username, "password": password},
            )
            _require_success(
                opener,
                origin,
                "/api/auth/verify",
                method="POST",
                payload={"code": _totp_code(secret)},
                headers={"X-CSRF-Token": password_result["csrf_token"]},
            )
            _require_success(opener, origin, "/api/dashboard")

            control_samples = []
            protected_samples = []
            for index in range(request_count + 5):
                paths = (
                    ("/api/health", "/api/session/check")
                    if index % 2 == 0
                    else ("/api/session/check", "/api/health")
                )
                for path in paths:
                    started = time.perf_counter_ns()
                    status, body = _request(opener, origin, path)
                    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
                    if status != 200:
                        raise RuntimeError(
                            "{} returned HTTP {} during measurement: {}".format(
                                path, status, body.decode("utf-8", "replace")
                            )
                        )
                    if index >= 5:
                        samples = control_samples if path == "/api/health" else protected_samples
                        samples.append(elapsed_ms)

            return {
                "measured_at_utc": datetime.now(timezone.utc).isoformat(),
                "environment": {
                    "python": platform.python_version(),
                    "platform": platform.platform(),
                    "fastapi": _package_version("fastapi"),
                    "starlette": _package_version("starlette"),
                    "scikit_learn": _package_version("scikit-learn"),
                },
                "method": "Alternating urllib loopback requests to /api/health and an authenticated /api/session/check; separate temporary SQLite database; first five pairs excluded as warm-up.",
                "pairs": request_count,
                "control_endpoint": "/api/health",
                "protected_endpoint": "/api/session/check",
                "control_latency_ms": {
                    "median": round(statistics.median(control_samples), 3),
                    "p95": round(_percentile(control_samples, 0.95), 3),
                    "samples": [round(value, 3) for value in control_samples],
                },
                "protected_latency_ms": {
                    "median": round(statistics.median(protected_samples), 3),
                    "p95": round(_percentile(protected_samples, 0.95), 3),
                    "samples": [round(value, 3) for value in protected_samples],
                },
                "median_difference_ms": round(
                    statistics.median(protected_samples) - statistics.median(control_samples),
                    3,
                ),
                "interpretation": "Local HTTP API latency only. The control and protected routes do different work, so the difference is descriptive, not a causal cost estimate. This synthetic probe does not evaluate security effectiveness or production throughput.",
            }
        finally:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--requests",
        type=int,
        default=100,
        help="number of paired endpoint measurements (minimum 20; default 100)",
    )
    parser.add_argument(
        "--report-out",
        help="optional path for the JSON report; raw latency samples contain no account/session identifiers",
    )
    args = parser.parse_args()
    if args.requests < 20 or args.requests > 10000:
        parser.error("--requests must be between 20 and 10000")

    report = _measure(args.requests)
    if args.report_out:
        output = Path(args.report_out).expanduser()
        output.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                prefix=output.name + ".",
                suffix=".tmp",
                dir=str(output.parent),
                delete=False,
            ) as temporary:
                temporary_path = Path(temporary.name)
                json.dump(report, temporary, indent=2, sort_keys=True)
                temporary.write("\n")
                temporary.flush()
                os.fsync(temporary.fileno())
            os.replace(str(temporary_path), str(output))
        finally:
            if temporary_path and temporary_path.exists():
                temporary_path.unlink()
        report["report_path"] = str(output.resolve())
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
