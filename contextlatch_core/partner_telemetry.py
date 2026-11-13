"""Shared local-demo signing key for partner-host decision telemetry."""

import os
import secrets
import hmac
import hashlib
from pathlib import Path


def partner_secret():
    configured = os.environ.get("CONTEXTLATCH_PARTNER_SECRET")
    if configured:
        if len(configured) < 32:
            raise RuntimeError("CONTEXTLATCH_PARTNER_SECRET must contain at least 32 characters.")
        return configured.encode("utf-8")

    project_root = Path(__file__).resolve().parents[1]
    instance = Path(
        os.environ.get("CONTEXTLATCH_INSTANCE", project_root / "instance")
    )
    instance.mkdir(parents=True, exist_ok=True)
    path = instance / "partner-demo.secret"
    try:
        descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        secret = path.read_bytes()
    else:
        secret = secrets.token_bytes(48)
        try:
            os.write(descriptor, secret)
        finally:
            os.close(descriptor)
    if len(secret) < 32:
        raise RuntimeError("The stored partner telemetry secret is invalid.")
    if path.stat().st_mode & 0o077:
        os.chmod(path, 0o600)
    return secret


def partner_control_signature(timestamp, method, path, app_id):
    """Sign a narrow partner-to-console control-plane request.

    The signature binds the timestamp, HTTP method, route, and registered local
    demo app identity. It is used for read-only policy synchronization; event
    ingestion continues to sign the event body separately.
    """
    canonical = "\n".join((str(timestamp), str(method).upper(), str(path), str(app_id)))
    return hmac.new(partner_secret(), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
