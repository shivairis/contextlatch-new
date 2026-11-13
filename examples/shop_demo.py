"""Separate localhost ecommerce-style host protected by ContextLatch."""

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import sqlite3
import ssl
import struct
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from contextlatch import ContextLatchMiddleware, SessionContextGate
from contextlatch_core.partner_telemetry import partner_secret


logger = logging.getLogger("contextlatch.shop-demo")
PROJECT_ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_INSTANCE", PROJECT_ROOT / "instance"))
DATABASE = Path(os.environ.get("CONTEXTLATCH_SHOP_DATABASE", INSTANCE / "shop-demo.sqlite3"))
CONTROL_URL = os.environ.get("CONTEXTLATCH_CONTROL_URL", "http://127.0.0.1:8000").rstrip("/")
SHOP_HTTPS = bool(os.environ.get("CONTEXTLATCH_TLS_CERTFILE") and os.environ.get("CONTEXTLATCH_TLS_KEYFILE")) or os.environ.get("CONTEXTLATCH_TLS_TERMINATED", "0").lower() in {"1", "true", "yes"}
COOKIE_KEY = os.environ.get("CONTEXTLATCH_SHOP_COOKIE_KEY")
COOKIE_KEY_PATH = INSTANCE / "shop-demo-cookie.secret"
if COOKIE_KEY and len(COOKIE_KEY) < 32:
    raise RuntimeError("CONTEXTLATCH_SHOP_COOKIE_KEY must contain at least 32 characters.")
if not COOKIE_KEY:
    INSTANCE.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(
            str(COOKIE_KEY_PATH), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
    except FileExistsError:
        COOKIE_KEY = COOKIE_KEY_PATH.read_text(encoding="ascii").strip()
    else:
        COOKIE_KEY = secrets.token_urlsafe(48)
        try:
            os.write(descriptor, COOKIE_KEY.encode("ascii"))
        finally:
            os.close(descriptor)
if len(COOKIE_KEY) < 32:
    raise RuntimeError("The stored shop cookie signing key is invalid.")
if COOKIE_KEY_PATH.exists() and COOKIE_KEY_PATH.stat().st_mode & 0o077:
    os.chmod(COOKIE_KEY_PATH, 0o600)

DEMO_USERNAME = os.environ.get("CONTEXTLATCH_SHOP_USERNAME", "demo-customer")
DEMO_PASSWORD = os.environ.get("CONTEXTLATCH_SHOP_PASSWORD", "shop-demo-only")
TOTP_SECRET_PATH = INSTANCE / "shop-demo-totp.secret"


def _totp_secret():
    INSTANCE.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(
            str(TOTP_SECRET_PATH), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
    except FileExistsError:
        secret = TOTP_SECRET_PATH.read_text(encoding="ascii").strip()
    else:
        secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        try:
            os.write(descriptor, secret.encode("ascii"))
        finally:
            os.close(descriptor)
    if TOTP_SECRET_PATH.stat().st_mode & 0o077:
        os.chmod(TOTP_SECRET_PATH, 0o600)
    return secret


TOTP_SECRET = _totp_secret()
DB = str(DATABASE)
Path(DB).parent.mkdir(parents=True, exist_ok=True)


def _connect():
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    return db


with _connect() as database:
    database.execute("PRAGMA journal_mode=WAL")
    database.execute(
        """CREATE TABLE IF NOT EXISTS shop_sessions (
            sid_hash TEXT PRIMARY KEY,
            state TEXT NOT NULL,
            created_at REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        )"""
    )
    database.execute(
        """CREATE TABLE IF NOT EXISTS shop_authenticator (
            username TEXT PRIMARY KEY,
            last_counter INTEGER NOT NULL
        )"""
    )
    database.execute(
        "INSERT OR IGNORE INTO shop_authenticator(username,last_counter) VALUES(?,?)",
        (DEMO_USERNAME, -1),
    )


def _sid_hash(sid):
    return hmac.new(COOKIE_KEY.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256).hexdigest()


def _totp_counter(code):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    key = base64.b32decode(TOTP_SECRET + "=" * (-len(TOTP_SECRET) % 8))
    current = int(time.time() // 30)
    for counter in (current - 1, current, current + 1):
        if counter < 0:
            continue
        digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
        if hmac.compare_digest("%06d" % (number % 1_000_000), code):
            return counter
    return None


def _valid_totp(code):
    counter = _totp_counter(code)
    if counter is None:
        return False
    with _connect() as database:
        row = database.execute(
            "SELECT last_counter FROM shop_authenticator WHERE username=?",
            (DEMO_USERNAME,),
        ).fetchone()
        if not row or counter <= row["last_counter"]:
            return False
        database.execute(
            "UPDATE shop_authenticator SET last_counter=? WHERE username=?",
            (counter, DEMO_USERNAME),
        )
    return True


gate = SessionContextGate(enable_client_sensor=True)
app = FastAPI(title="ContextLatch Partner Shop Demo", version="0.1.0")


async def _resolve_host_session(request):
    sid = request.session.get("sid")
    if not sid:
        return None
    with _connect() as database:
        row = database.execute(
            "SELECT sid_hash,state,revoked,created_at FROM shop_sessions WHERE sid_hash=?",
            (_sid_hash(sid),),
        ).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        return None
    return {"id": row["sid_hash"], **json.loads(row["state"])}


async def _revoke_host_session(record, request):
    with _connect() as database:
        database.execute(
            "UPDATE shop_sessions SET revoked=1 WHERE sid_hash=?",
            (record["id"],),
        )
    request.session.clear()


def _signed_telemetry(event):
    body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
    timestamp = str(int(time.time()))
    signature = hmac.new(
        partner_secret(),
        timestamp.encode("ascii") + b"." + body,
        hashlib.sha256,
    ).hexdigest()
    request = urllib.request.Request(
        CONTROL_URL + "/api/partner/events",
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-ContextLatch-Timestamp": timestamp,
            "X-ContextLatch-Signature": signature,
        },
        method="POST",
    )
    try:
        tls_context = ssl.create_default_context(cafile=os.environ["CONTEXTLATCH_TLS_CERTFILE"]) if CONTROL_URL.startswith("https://") and os.environ.get("CONTEXTLATCH_TLS_CERTFILE") else None
        with urllib.request.urlopen(request, timeout=2, context=tls_context) as response:
            if response.status != 200:
                raise RuntimeError("The ContextLatch console rejected partner telemetry.")
    except (OSError, urllib.error.URLError, TimeoutError):
        logger.exception(
            "Could not deliver signed event to the ContextLatch console; "
            "the shop policy decision remains enforced locally."
        )


async def _report_decision(request, session, decision):
    event = {
        "event_id": uuid.uuid4().hex,
        "app_id": "demo-shop",
        "route": "shop.checkout",
        "decision": decision["decision"],
        "score": float(decision["score"]),
        "changed_signals": list(decision["changes"]),
    }
    await asyncio.to_thread(_signed_telemetry, event)


def _protect_checkout(request):
    return request.url.path == "/api/checkout"


def _checkout_sensitivity(request):
    # The example protects a checkout preview, not a real payment. Its host
    # still marks this route high-sensitivity so weak or stale context cannot
    # silently receive the same treatment as a routine storefront read.
    return "high" if request.url.path == "/api/checkout" else "normal"


app.add_middleware(
    ContextLatchMiddleware,
    session_resolver=_resolve_host_session,
    revoke_session=_revoke_host_session,
    gate=gate,
    on_decision=_report_decision,
    should_protect=_protect_checkout,
    action_sensitivity=_checkout_sensitivity,
    excluded_paths=("/api/status", "/api/login", "/api/step-up", "/api/config"),
)
app.add_middleware(
    SessionMiddleware,
    secret_key=COOKIE_KEY,
    session_cookie="__Host-contextlatch_shop" if SHOP_HTTPS else "contextlatch_shop",
    max_age=3600,
    same_site="lax",
    https_only=SHOP_HTTPS,
)

# Serve ContextLatch sensor SDK
from fastapi.staticfiles import StaticFiles
app.mount("/static", StaticFiles(directory=PROJECT_ROOT / "static"), name="static")


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=6)


class StepUpBody(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class CheckoutLine(BaseModel):
    sku: str = Field(min_length=1, max_length=40)
    quantity: int = Field(ge=1, le=5)


class CheckoutBody(BaseModel):
    csrf_token: str = Field(min_length=32, max_length=128)
    items: list[CheckoutLine] = Field(default_factory=list, max_length=8)


def _check_csrf(request, token):
    if not request.session.get("csrf") or not hmac.compare_digest(
        request.session["csrf"], token
    ):
        raise HTTPException(status_code=403, detail="Reload the shop and try again.")


@app.get("/", response_class=HTMLResponse)
def storefront():
    return HTMLResponse(PAGE)


@app.get("/api/config")
def demo_config(request: Request):
    peer = request.client.host if request.client else ""
    try:
        if not ipaddress.ip_address(peer).is_loopback:
            raise HTTPException(status_code=404, detail="Not found.")
    except ValueError:
        raise HTTPException(status_code=404, detail="Not found.")
    return {
        "username": DEMO_USERNAME,
        "password": DEMO_PASSWORD,
        "totp_secret": TOTP_SECRET,
        "warning": "Local demonstration credentials only. This sample has no real customers, orders, inventory, or payment processing.",
    }


@app.get("/api/status")
def shop_status(request: Request):
    return {
        "authenticated": bool(request.session.get("sid")),
        "csrf_token": request.session.get("csrf"),
    }


@app.post("/api/login")
def shop_login(body: LoginBody, request: Request):
    if not (
        hmac.compare_digest(body.username, DEMO_USERNAME)
        and hmac.compare_digest(body.password, DEMO_PASSWORD)
    ):
        raise HTTPException(status_code=401, detail="Demo account credentials are invalid.")
    if not _valid_totp(body.code):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    record = {}
    gate.capture_request_after_auth(record, request)
    with _connect() as database:
        database.execute(
            "INSERT INTO shop_sessions(sid_hash,state,created_at) VALUES(?,?,?)",
            (_sid_hash(sid), json.dumps(record, separators=(",", ":")), time.time()),
        )
    request.session.clear()
    request.session.update({"sid": sid, "csrf": csrf})
    return {"authenticated": True, "csrf_token": csrf}


@app.post("/api/step-up")
def shop_step_up(body: StepUpBody, request: Request):
    session = _resolve_shop_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if not _valid_totp(body.code):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    gate.refresh_request_after_step_up(session, request)
    session_id = session.pop("id")
    with _connect() as database:
        database.execute(
            "UPDATE shop_sessions SET state=? WHERE sid_hash=? AND revoked=0",
            (json.dumps(session, separators=(",", ":")), session_id),
        )
    return {"verified": True, "csrf_token": request.session["csrf"]}


def _resolve_shop_session(request):
    sid = request.session.get("sid")
    if not sid:
        raise HTTPException(status_code=401, detail="Sign in to the demo shop first.")
    with _connect() as database:
        row = database.execute(
            "SELECT sid_hash,state,revoked,created_at FROM shop_sessions WHERE sid_hash=?",
            (_sid_hash(sid),),
        ).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Shop session is no longer active.")
    return {"id": row["sid_hash"], **json.loads(row["state"])}


@app.post("/api/checkout")
def checkout(request: Request, body: Optional[CheckoutBody] = None):
    active_session = request.session.get("sid")
    if not active_session:
        raise HTTPException(status_code=401, detail="Sign in to the demo shop first.")
    _resolve_shop_session(request)
    if body is None:
        raise HTTPException(status_code=422, detail="Add at least one item before checkout review.")
    _check_csrf(request, body.csrf_token)
    catalogue = {
        "mug": ("Stoneware mug", 18.00),
        "tote": ("Market tote", 24.00),
        "journal": ("Field journal", 12.00),
    }
    lines = []
    for item in body.items:
        product = catalogue.get(item.sku)
        if product is None:
            raise HTTPException(status_code=422, detail="One of the selected items is unavailable.")
        name, unit_price = product
        lines.append({
            "name": name,
            "quantity": item.quantity,
            "unit_price": unit_price,
            "line_total": round(unit_price * item.quantity, 2),
        })
    subtotal = round(sum(line["line_total"] for line in lines), 2)
    return {
        "checked": True,
        "message": "The protected checkout review was allowed and passed. No order or payment was created.",
        "item_count": sum(line["quantity"] for line in lines),
        "subtotal": subtotal,
        "items": lines,
    }


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#f5f2eb"><title>Forma — Field & Form</title>
<script src="/static/contextlatch.js"></script>
<style>
:root{font-family:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#25332f;background:#f5f2eb;font-synthesis:none;text-rendering:optimizeLegibility;--paper:#f5f2eb;--white:#fffefa;--ink:#25332f;--muted:#68756d;--line:#e3dfd5;--green:#315f4a;--green-dark:#254b3a;--green-pale:#e8eee7;--orange:#cf8150;--shadow:0 12px 35px rgba(43,57,46,.07)}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;min-width:320px;background:var(--paper)}button,input{font:inherit}button{cursor:pointer}a{color:inherit}.top{height:72px;position:sticky;top:0;z-index:5;display:flex;align-items:center;justify-content:space-between;padding:0 max(26px,calc((100vw - 1280px)/2));background:rgba(245,242,235,.94);border-bottom:1px solid var(--line);backdrop-filter:blur(14px)}.brand{display:flex;align-items:center;gap:10px;text-decoration:none;font-family:Georgia,serif;font-size:21px;letter-spacing:-.6px}.brand-mark{width:30px;height:30px;display:grid;place-items:center;border-radius:50%;background:var(--green);color:#f8f4eb;font:italic 17px Georgia,serif}.brand small{display:block;margin-top:1px;color:var(--muted);font:600 8px Inter,sans-serif;letter-spacing:1.5px}.nav{display:flex;gap:28px;margin-left:60px}.nav a{color:#59665f;text-decoration:none;font-size:12px}.nav a:hover{color:var(--green)}.top-right{display:flex;align-items:center;gap:10px}.secure{display:flex;align-items:center;gap:7px;padding:8px 11px;border:1px solid #d8e2d7;border-radius:99px;color:var(--green);background:#f8faf6;font-size:10px;font-weight:650}.dot{width:7px;height:7px;border-radius:50%;background:#5a9b75;box-shadow:0 0 0 3px #e4eee5}.bag-button,.icon-button{position:relative;width:39px;height:39px;display:grid;place-items:center;border:1px solid var(--line);border-radius:50%;color:var(--ink);background:var(--white)}.bag-button:hover,.icon-button:hover{border-color:#bbc9ba;background:#f8faf5}.bag-count{position:absolute;top:-3px;right:-3px;min-width:17px;height:17px;padding:0 4px;display:grid;place-items:center;border-radius:99px;background:var(--green);color:#fff;font-size:9px}.wrap{width:min(1280px,100%);margin:auto;padding:0 28px}.hero{min-height:360px;display:grid;grid-template-columns:1fr .8fr;align-items:center;gap:30px;padding:56px 0 45px}.eyebrow{display:flex;align-items:center;gap:8px;color:var(--green);font-size:9px;font-weight:700;letter-spacing:1.55px;text-transform:uppercase}.eyebrow i{width:18px;height:1px;background:var(--orange)}h1,h2,h3,p{margin-top:0}.hero h1{max-width:650px;margin:19px 0 15px;font:400 clamp(42px,5.3vw,68px)/1.02 Georgia,"Times New Roman",serif;letter-spacing:-2.6px}.hero h1 em{color:var(--green);font-weight:400}.hero-copy{max-width:510px;color:var(--muted);font-size:13px;line-height:1.75}.hero-actions{display:flex;align-items:center;gap:17px;margin-top:25px}.btn{min-height:42px;display:inline-flex;align-items:center;justify-content:center;gap:10px;padding:0 17px;border:1px solid transparent;border-radius:5px;background:var(--green);color:#fff;font-size:11px;font-weight:650;text-decoration:none;transition:transform .18s ease,background .18s ease,box-shadow .18s ease}.btn:hover:not(:disabled){transform:translateY(-2px);background:var(--green-dark);box-shadow:0 8px 18px #315f4a25}.btn:active:not(:disabled){transform:translateY(0)}.btn:disabled{opacity:.55;cursor:wait}.btn-secondary{color:var(--ink);background:var(--white);border-color:var(--line)}.btn-secondary:hover:not(:disabled){color:var(--green);background:#fffefa;border-color:#c2cec0}.text-link{color:var(--green);font-size:11px;text-decoration:none}.hero-art{position:relative;justify-self:end;width:min(100%,490px);height:278px;overflow:hidden;border-radius:46% 46% 4px 4px;background:linear-gradient(150deg,#d8c8ad,#e8e0d2 45%,#c4c9b8);box-shadow:var(--shadow)}.hero-art:before{content:"";position:absolute;inset:16px;border:1px solid rgba(255,255,255,.5);border-radius:46% 46% 2px 2px}.sun{position:absolute;top:31px;right:58px;width:78px;height:78px;border-radius:50%;background:#df9f69;opacity:.8}.horizon{position:absolute;left:0;right:0;bottom:0;height:94px;background:linear-gradient(168deg,transparent 0 12%,#9aa28a 13% 100%)}.ceramic{position:absolute;z-index:2;left:35%;bottom:38px;width:112px;height:116px;border-radius:14px 14px 38px 38px;background:linear-gradient(100deg,#f6f0e4,#d9cfbd 58%,#c9bda9);box-shadow:inset -12px -4px 17px #86755a20,0 18px 22px #35453224;transform:rotate(-5deg)}.ceramic:before{content:"";position:absolute;right:-37px;top:27px;width:45px;height:56px;border:12px solid #d4c9b5;border-left:0;border-radius:0 32px 32px 0}.ceramic:after{content:"";position:absolute;left:8px;right:8px;top:11px;height:9px;border-radius:50%;background:#9c8a6c}.hero-art-label{position:absolute;z-index:3;right:24px;bottom:21px;padding:11px 13px;border:1px solid #ffffff80;border-radius:5px;background:#fffefaeb;backdrop-filter:blur(6px)}.hero-art-label small{display:block;color:var(--muted);font-size:8px;letter-spacing:1.2px}.hero-art-label strong{display:block;margin-top:4px;font:400 15px Georgia,serif}.trustline{display:flex;justify-content:space-between;gap:15px;padding:15px 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line);color:var(--muted);font-size:10px}.trustline span{display:flex;align-items:center;gap:8px}.trustline b{color:var(--green);font-weight:650}.store-layout{display:grid;grid-template-columns:minmax(0,1fr) 310px;gap:30px;padding:45px 0 74px}.section-top{display:flex;align-items:flex-end;justify-content:space-between;gap:15px;margin-bottom:21px}.section-top h2{margin:6px 0 0;font:400 30px Georgia,serif;letter-spacing:-.5px}.section-top p{margin:5px 0 0;color:var(--muted);font-size:11px}.filters{display:flex;gap:6px;margin-bottom:17px}.filter{padding:7px 11px;border:1px solid var(--line);border-radius:99px;background:transparent;color:var(--muted);font-size:10px}.filter.active,.filter:hover{border-color:#b8c9b9;background:var(--green-pale);color:var(--green)}.products{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}.product-card{min-width:0;overflow:hidden;border:1px solid var(--line);border-radius:7px;background:var(--white);transition:transform .2s ease,box-shadow .2s ease,border-color .2s ease}.product-card:hover{transform:translateY(-3px);border-color:#d0d8ca;box-shadow:0 12px 25px #354c3a12}.product-art{height:180px;position:relative;display:grid;place-items:center;overflow:hidden;background:#eae5d9}.product-art:before{content:"";position:absolute;width:170px;height:170px;border-radius:50%;background:#f4f0e7}.product-art.mug{background:linear-gradient(145deg,#e8e4d9,#d8d7c9)}.product-art.tote{background:linear-gradient(145deg,#d8e0d5,#c8d2c7)}.product-art.journal{background:linear-gradient(145deg,#e8d8c8,#dbcabb)}.shape{z-index:1;position:relative;filter:drop-shadow(0 10px 10px #28352b22)}.mug-shape{width:76px;height:82px;border-radius:9px 9px 26px 26px;background:linear-gradient(100deg,#f7f1e3,#d6cbb7);box-shadow:inset -7px -4px 12px #80715a22}.mug-shape:after{content:"";position:absolute;right:-26px;top:20px;width:31px;height:33px;border:8px solid #d9cfbd;border-left:0;border-radius:0 22px 22px 0}.tote-shape{width:85px;height:82px;border-radius:5px 5px 13px 13px;background:linear-gradient(100deg,#71856e,#526c58);transform:rotate(3deg)}.tote-shape:before{content:"";position:absolute;left:20px;top:-26px;width:38px;height:36px;border:5px solid #526c58;border-bottom:0;border-radius:25px 25px 0 0}.tote-shape:after{content:"F";position:absolute;inset:21px 0 auto;text-align:center;color:#e9e6d8;font:italic 18px Georgia,serif}.journal-shape{width:67px;height:91px;border:5px solid #8d5d43;border-radius:4px;background:linear-gradient(100deg,#b77c58,#9e694b);transform:rotate(-8deg)}.journal-shape:before{content:"";position:absolute;inset:10px 8px;border:1px solid #edcfaa}.journal-shape:after{content:"FIELD NOTES";position:absolute;left:11px;top:39px;color:#f0d6b5;font:600 6px Inter,sans-serif;letter-spacing:1px}.product-meta{padding:13px}.product-meta-top{display:flex;align-items:center;justify-content:space-between;gap:8px}.product-meta h3{margin:0;color:var(--ink);font:400 16px Georgia,serif}.price{color:var(--ink);font-size:12px;font-weight:650}.product-meta p{min-height:30px;margin:6px 0 12px;color:var(--muted);font-size:10px;line-height:1.45}.add{width:100%;min-height:34px;border:1px solid #d6ddd4;border-radius:4px;background:transparent;color:var(--green);font-size:10px;font-weight:650;transition:.16s}.add:hover{border-color:var(--green);background:var(--green);color:#fff}.side{display:grid;align-content:start;gap:13px}.side-card{padding:17px;border:1px solid var(--line);border-radius:7px;background:var(--white)}.side-card h3{margin:0 0 5px;font:400 18px Georgia,serif}.side-card>p{margin:0;color:var(--muted);font-size:10px;line-height:1.5}.cart-lines{display:grid;gap:10px;margin:13px 0}.empty-cart{padding:15px 0;color:var(--muted);font-size:11px}.cart-line{display:grid;grid-template-columns:1fr auto;gap:8px;align-items:center;padding-bottom:9px;border-bottom:1px solid var(--line)}.cart-line strong{display:block;font-size:10px;font-weight:600}.cart-line small{color:var(--muted);font-size:9px}.qty{display:flex;align-items:center;gap:6px}.qty button{width:23px;height:23px;border:1px solid var(--line);border-radius:50%;background:transparent;color:var(--ink)}.qty span{min-width:12px;text-align:center;font-size:10px}.subtotal{display:flex;justify-content:space-between;padding:11px 0;border-top:1px solid var(--line);font-size:11px}.subtotal strong{font-size:13px}.full{width:100%}.cart-note{margin-top:8px!important;font-size:9px!important}.auth-card{border-color:#d8e2d7;background:#f8faf6}.auth-top{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px}.auth-top h3{margin:0}.auth-badge{padding:5px 8px;border-radius:99px;background:var(--green-pale);color:var(--green);font-size:8px;font-weight:700}.auth-fields{display:grid;gap:8px;margin-top:12px}.auth-fields label{display:grid;gap:4px;color:var(--muted);font-size:9px;font-weight:600}.auth-fields input,.modal input{width:100%;height:37px;padding:0 10px;border:1px solid #d9ded6;border-radius:4px;background:var(--white);color:var(--ink);font-size:11px;outline:none}.auth-fields input:focus,.modal input:focus{border-color:#75957d;box-shadow:0 0 0 3px #315f4a18}.totp-input{letter-spacing:4px;font-variant-numeric:tabular-nums}.auth-help{margin-top:10px!important}.auth-help details{border-top:1px solid #dce3d9;padding-top:9px}.auth-help summary{cursor:pointer;color:var(--green);font-weight:650}.auth-help code{display:block;margin-top:7px;padding:8px;border-radius:4px;background:#edf0e9;color:#3f5146;font-size:9px;overflow-wrap:anywhere}.auth-message{min-height:15px;margin:9px 0 0;color:var(--green);font-size:10px;line-height:1.4}.auth-message.error{color:#a94340}.foot{padding:21px 0 28px;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:12px;color:var(--muted);font-size:9px}.foot a{color:var(--green);text-decoration:none}.notice{margin:15px 0;padding:10px 12px;border:1px solid #e5d7c5;border-radius:5px;background:#f7f0e5;color:#725b41;font-size:10px;line-height:1.5}.modal-backdrop{position:fixed;inset:0;z-index:10;display:none;place-items:center;padding:18px;background:#1d2b25a8;backdrop-filter:blur(6px)}.modal-backdrop.open{display:grid;animation:fade .18s ease}.modal{width:min(100%,480px);padding:23px;border:1px solid #e5e0d7;border-radius:9px;background:var(--white);box-shadow:0 24px 70px #14271f40;animation:rise .22s ease}.modal-head{display:flex;justify-content:space-between;gap:12px}.modal-head h2{margin:0;font:400 24px Georgia,serif}.modal-close{width:30px;height:30px;border:1px solid var(--line);border-radius:50%;background:transparent;color:var(--muted)}.modal-copy{margin:6px 0 15px;color:var(--muted);font-size:11px;line-height:1.5}.review-lines{display:grid;gap:8px;padding:11px 0;border-block:1px solid var(--line)}.review-line{display:flex;justify-content:space-between;gap:10px;color:var(--muted);font-size:10px}.review-total{display:flex;justify-content:space-between;margin:12px 0 16px;font-size:12px}.review-total strong{font-size:16px}.step-panel{display:none;margin-top:13px;padding:13px;border:1px solid #e6d6b7;border-radius:5px;background:#faf5ec}.step-panel.open{display:block}.step-panel label{display:grid;gap:6px;color:#705a3d;font-size:10px;font-weight:650}.step-actions{display:flex;gap:8px;margin-top:10px}.step-actions .btn{flex:1}.feedback{padding:12px 0;color:var(--green);font-size:11px;line-height:1.55}.feedback.error{color:#a94340}.toast{position:fixed;z-index:12;right:22px;bottom:20px;max-width:min(380px,calc(100vw - 30px));padding:12px 15px;border:1px solid #d8e2d7;border-radius:6px;background:#fffefa;color:var(--ink);box-shadow:var(--shadow);font-size:11px;transform:translateY(12px);opacity:0;pointer-events:none;transition:.2s}.toast.show{transform:translateY(0);opacity:1}@keyframes fade{from{opacity:0}to{opacity:1}}@keyframes rise{from{opacity:0;transform:translateY(8px) scale(.99)}to{opacity:1;transform:translateY(0) scale(1)}}
@media(max-width:950px){.nav{margin-left:10px;gap:16px}.store-layout{grid-template-columns:minmax(0,1fr) 270px;gap:17px}.hero{min-height:320px}.product-art{height:150px}}
@media(max-width:720px){.top{height:60px;padding-inline:16px}.nav{display:none}.secure{font-size:9px}.wrap{padding-inline:17px}.hero{grid-template-columns:1fr;gap:22px;padding:42px 0 29px}.hero h1{font-size:48px}.hero-art{justify-self:stretch;width:100%;height:220px}.store-layout{grid-template-columns:1fr;padding:30px 0 50px}.products{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.product-art{height:150px}.trustline{flex-wrap:wrap}.side{grid-template-columns:1fr 1fr;align-items:start}.auth-card{grid-column:1/-1}.foot{flex-direction:column}.section-top h2{font-size:26px}}
@media(max-width:440px){.products{grid-template-columns:1fr 1fr}.product-art{height:125px}.product-meta{padding:10px}.product-meta h3{font-size:14px}.product-meta p{font-size:9px}.hero h1{font-size:41px;letter-spacing:-1.7px}.hero-copy{font-size:12px}.hero-art{height:195px}.side{grid-template-columns:1fr}.auth-card{grid-column:auto}.trustline{font-size:9px}.top-right{gap:7px}.secure{padding:7px 8px}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important}}
</style></head>
<body>
<header class="top"><a class="brand" href="#top"><span class="brand-mark">f</span><span>forma<small>FIELD & FORM</small></span></a><nav class="nav"><a href="#collection">Objects</a><a href="#story">Our approach</a><a href="#account">Account</a></nav><div class="top-right"><span class="secure"><i class="dot"></i><span id="secure-label">Protected checkout</span></span><button class="bag-button" id="bag-jump" aria-label="View shopping bag">Bag <span class="bag-count" id="bag-count">0</span></button></div></header>
<main class="wrap" id="top">
  <section class="hero"><div><div class="eyebrow"><i></i> Thoughtful things, made to be kept</div><h1>Make room for<br><em>everyday rituals.</em></h1><p class="hero-copy">A considered collection for the little moments that make a day feel like your own. Simple forms, honest materials, made for daily use.</p><div class="hero-actions"><a class="btn" href="#collection">Explore the collection <span>↘</span></a><a class="text-link" href="#story">A little about us</a></div></div><div class="hero-art" aria-label="Illustration of a handmade ceramic mug at sunrise"><div class="sun"></div><div class="horizon"></div><div class="ceramic"></div><div class="hero-art-label"><small>THE MORNING EDIT · 01</small><strong>Slow starts, good things.</strong></div></div></section>
  <div class="trustline"><span><b>01</b> Small-batch objects</span><span><b>02</b> Useful by design</span><span><b>03</b> A considered checkout</span><span><b id="session-state">Sign in to begin</b></span></div>
  <div class="notice"><strong>Local product demonstration.</strong> This sample shop has no real inventory, customer accounts, orders, or payment processing. The checkout review is a real request to the separate host and is protected by ContextLatch middleware.</div>
  <div class="store-layout" id="collection"><section><div class="section-top"><div><div class="eyebrow"><i></i> The collection</div><h2>Useful, lovely, lasting.</h2><p>Three everyday pieces from the local demo catalogue.</p></div></div><div class="filters" aria-label="Filter products"><button class="filter active" data-filter="all">All objects</button><button class="filter" data-filter="table">At the table</button><button class="filter" data-filter="carry">On the go</button><button class="filter" data-filter="paper">On paper</button></div><div class="products">
    <article class="product-card" data-category="table"><div class="product-art mug"><div class="shape mug-shape"></div></div><div class="product-meta"><div class="product-meta-top"><h3>Stoneware mug</h3><span class="price">$18</span></div><p>Softly glazed, balanced in the hand.</p><button class="add" data-sku="mug">Add to bag <span>＋</span></button></div></article>
    <article class="product-card" data-category="carry"><div class="product-art tote"><div class="shape tote-shape"></div></div><div class="product-meta"><div class="product-meta-top"><h3>Market tote</h3><span class="price">$24</span></div><p>Room for the market and the long way home.</p><button class="add" data-sku="tote">Add to bag <span>＋</span></button></div></article>
    <article class="product-card" data-category="paper"><div class="product-art journal"><div class="shape journal-shape"></div></div><div class="product-meta"><div class="product-meta-top"><h3>Field journal</h3><span class="price">$12</span></div><p>A good place for thoughts in progress.</p><button class="add" data-sku="journal">Add to bag <span>＋</span></button></div></article>
  </div></section>
  <aside class="side" id="bag"><section class="side-card"><h3>Your bag</h3><p>A quick review before the protected checkout.</p><div class="cart-lines" id="cart-lines"><div class="empty-cart">Your bag is empty. Add an object to get started.</div></div><div class="subtotal"><span>Subtotal</span><strong id="subtotal">$0.00</strong></div><button class="btn full" id="checkout" disabled>Review checkout <span>→</span></button><p class="cart-note">No order is placed and no payment is taken.</p></section>
  <section class="side-card auth-card" id="account"><div class="auth-top"><h3>Your account</h3><span class="auth-badge" id="auth-badge">Not signed in</span></div><p id="auth-intro">Sign in with this host’s local demo account. The shop captures its own session baseline after TOTP succeeds.</p><div class="auth-fields"><label>Username<input id="username" autocomplete="username"></label><label>Password<input id="password" type="password" autocomplete="current-password"></label><label>Authenticator code<input id="code" class="totp-input" inputmode="numeric" maxlength="6" placeholder="6 digits" autocomplete="one-time-code"></label><button class="btn full" id="login">Sign in securely <span>→</span></button></div><p class="auth-message" id="auth-message" role="status"></p><div class="auth-help"><details><summary>Local demo access</summary><p class="small">These credentials are generated for this local demonstration only. Add the secret to an authenticator app.</p><div id="demo-access"></div></details></div></section>
  <section class="side-card" id="story"><div class="eyebrow"><i></i> A considered checkout</div><p style="margin-top:9px">The storefront is a separate app. Its host owns sign-in and TOTP. ContextLatch evaluates the live checkout request before the protected route runs.</p><a class="text-link" href="//localhost:8000/integrations" target="_blank" rel="noreferrer">See the middleware integration ↗</a><br><a class="text-link" href="//localhost:8000/partner-events" target="_blank" rel="noreferrer">See recorded decisions ↗</a></section></aside></div>
  <footer class="foot"><span>FORMA · FIELD & FORM <span style="padding:0 6px">·</span> Independent local demo host</span><span>ContextLatch protects the checkout review route <a href="//localhost:8000/partner-events" target="_blank" rel="noreferrer">View security events ↗</a></span></footer>
</main>
<div class="modal-backdrop" id="checkout-modal" role="presentation"><section class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title"><div class="modal-head"><h2 id="modal-title">Review your bag</h2><button class="modal-close" id="modal-close" aria-label="Close">×</button></div><p class="modal-copy" id="modal-copy">ContextLatch checks this request before the host completes its checkout review.</p><div class="review-lines" id="review-lines"></div><div class="review-total"><span>Subtotal</span><strong id="review-total">$0.00</strong></div><div class="step-panel" id="step-panel"><label>Authenticator code<input id="step-code" class="totp-input" inputmode="numeric" maxlength="6" placeholder="Enter current 6-digit code" autocomplete="one-time-code"></label><div class="step-actions"><button class="btn btn-secondary" id="step-cancel">Not now</button><button class="btn" id="step-verify">Verify and retry</button></div></div><div class="feedback" id="checkout-feedback" role="status"></div><button class="btn full" id="confirm-checkout">Continue to protected review <span>→</span></button></section></div><div class="toast" id="toast" role="status"></div>
<script>
let csrf='';let config=null;let authenticated=false;let cart={};let pendingStepUp=false;const $=id=>document.getElementById(id);const catalog={mug:{name:'Stoneware mug',price:18},tote:{name:'Market tote',price:24},journal:{name:'Field journal',price:12}};const money=n=>'$'+n.toFixed(2);function message(text,isError=false){$('auth-message').textContent=text;$('auth-message').classList.toggle('error',isError)}function total(){return Object.entries(cart).reduce((sum,[sku,q])=>sum+catalog[sku].price*q,0)}function count(){return Object.values(cart).reduce((a,b)=>a+b,0)}function setAuth(value){authenticated=value;$('auth-badge').textContent=value?'Session active':'Not signed in';$('auth-badge').style.background=value?'#e2eee5':'';$('session-state').textContent=value?'Baseline captured after TOTP':'Sign in to begin';$('secure-label').textContent=value?'Session monitored':'Protected checkout';$('login').textContent=value?'Signed in · TOTP verified':'Sign in securely →';$('login').disabled=value;$('code').disabled=value;$('username').disabled=value;$('password').disabled=value;$('checkout').disabled=!value||count()===0;if(value)$('auth-intro').textContent='Your shop session is active. The protected checkout review checks its current request context.'}function renderCart(){const lines=Object.entries(cart).filter(([,q])=>q>0);$('bag-count').textContent=count();$('subtotal').textContent=money(total());$('checkout').disabled=!authenticated||!lines.length;$('cart-lines').innerHTML=lines.length?lines.map(([sku,q])=>`<div class="cart-line"><div><strong>${catalog[sku].name}</strong><small>${money(catalog[sku].price)} each</small></div><div class="qty"><button data-qty="${sku}" data-delta="-1" aria-label="Remove one ${catalog[sku].name}">−</button><span>${q}</span><button data-qty="${sku}" data-delta="1" aria-label="Add one ${catalog[sku].name}">＋</button></div></div>`).join(''):'<div class="empty-cart">Your bag is empty. Add an object to get started.</div>';const review=lines.map(([sku,q])=>`<div class="review-line"><span>${catalog[sku].name} × ${q}</span><strong>${money(catalog[sku].price*q)}</strong></div>`).join('');$('review-lines').innerHTML=review||'<div class="review-line"><span>No items selected</span><strong>$0.00</strong></div>';$('review-total').textContent=money(total())}function showModal(){if(!authenticated){$('account').scrollIntoView({behavior:'smooth',block:'center'});message('Sign in before you continue to checkout.',true);return}if(!count())return;renderCart();$('step-panel').classList.remove('open');$('checkout-feedback').textContent='';$('checkout-feedback').className='feedback';$('confirm-checkout').hidden=false;$('modal-title').textContent='Review your bag';$('modal-copy').textContent='ContextLatch checks this request before the host completes its checkout review.';$('checkout-modal').classList.add('open')}function items(){return Object.entries(cart).filter(([,q])=>q>0).map(([sku,quantity])=>({sku,quantity}))}async function call(path,body,extra={}){const r=await fetch(path,{method:body?'POST':'GET',credentials:'same-origin',headers:{'Content-Type':'application/json',...(csrf?{'X-CSRF-Token':csrf}:{}),...extra},body:body?JSON.stringify(body):undefined,cache:'no-store'});const data=await r.json().catch(()=>({}));return{r,data}}async function initSensor(){try{const response=await fetch(`${window.location.protocol}//localhost:8000/api/sensor/register`,{method:'POST',credentials:'include',headers:{'Content-Type':'application/json'},body:JSON.stringify({fingerprint:'shop-demo',hmac:'',data:{}})});const data=await response.json();if(data.session_key&&window.ContextLatchSensor)window.ContextLatchSensor.init({sessionKey:data.session_key})}catch(_){/* Sensor is supplemental; server middleware remains authoritative. */}}
function addAccessRow(label,value){const row=document.createElement('p');const name=document.createElement('b');name.textContent=label+': ';const code=document.createElement('code');code.textContent=value;row.append(name,code);$('demo-access').append(row)}
async function init(){try{const c=await call('/api/config');config=c.data;if(config.username){$('username').value=config.username;$('password').value=config.password;addAccessRow('Username',config.username);addAccessRow('Password',config.password);addAccessRow('Authenticator secret',config.totp_secret)}const s=await call('/api/status');csrf=s.data.csrf_token||'';setAuth(Boolean(s.data.authenticated));if(s.data.authenticated)message('Signed in. The shop baseline was captured after successful TOTP.');await initSensor()}catch(_){message('The local shop is still starting. Refresh this page in a moment.',true)}}
$('login').onclick=async()=>{message('');$('login').disabled=true;try{const{r,data}=await call('/api/login',{username:$('username').value,password:$('password').value,code:$('code').value});if(!r.ok){message(typeof data.detail==='string'?data.detail:data.detail?.message||'Sign-in failed.',true);return}csrf=data.csrf_token;setAuth(true);$('code').value='';message('Signed in. The host captured the session baseline after TOTP.');await initSensor()}catch(_){message('Could not reach the local shop. Check that its server is running.',true)}finally{$('login').disabled=authenticated}}
$('code').addEventListener('keydown',e=>{if(e.key==='Enter'&&!authenticated)$('login').click()});
document.querySelectorAll('.add').forEach(button=>button.onclick=()=>{const sku=button.dataset.sku;cart[sku]=(cart[sku]||0)+1;renderCart();button.textContent='Added to bag ✓';window.setTimeout(()=>button.innerHTML='Add to bag <span>＋</span>',900)});$('cart-lines').onclick=e=>{const button=e.target.closest('[data-qty]');if(!button)return;const sku=button.dataset.qty;cart[sku]=Math.max(0,(cart[sku]||0)+Number(button.dataset.delta));if(!cart[sku])delete cart[sku];renderCart()};document.querySelectorAll('.filter').forEach(button=>button.onclick=()=>{document.querySelectorAll('.filter').forEach(b=>b.classList.toggle('active',b===button));document.querySelectorAll('.product-card').forEach(card=>card.hidden=button.dataset.filter!=='all'&&card.dataset.category!==button.dataset.filter)});$('bag-jump').onclick=()=>$('bag').scrollIntoView({behavior:'smooth',block:'center'});$('checkout').onclick=showModal;$('modal-close').onclick=()=>$('checkout-modal').classList.remove('open');$('step-cancel').onclick=()=>{$('checkout-modal').classList.remove('open');pendingStepUp=false};$('checkout-modal').onclick=e=>{if(e.target===$('checkout-modal'))$('checkout-modal').classList.remove('open')};async function protectedReview(){const{r,data}=await call('/api/checkout',{csrf_token:csrf,items:items()});if(r.status===428){pendingStepUp=true;$('step-panel').classList.add('open');$('confirm-checkout').hidden=true;$('modal-title').textContent='Confirm it’s you';$('modal-copy').textContent='The session context changed. The shop is holding this checkout review until you verify with your authenticator.';$('checkout-feedback').textContent=typeof data.detail==='string'?data.detail:'Additional verification is required before this action.';$('checkout-feedback').className='feedback';return}if(!r.ok){$('checkout-feedback').textContent=typeof data.detail==='string'?data.detail:data.detail?.message||`The host returned ${r.status}.`;$('checkout-feedback').className='feedback error';return}pendingStepUp=false;$('step-panel').classList.remove('open');$('confirm-checkout').hidden=true;$('modal-title').textContent='Review complete';$('modal-copy').textContent='The separate shop host accepted the protected request.';$('checkout-feedback').textContent=`ContextLatch allowed the checkout review. ${data.item_count} item(s) · subtotal ${money(data.subtotal)}. No order or payment was created.`;$('checkout-feedback').className='feedback';} $('confirm-checkout').onclick=async()=>{const button=$('confirm-checkout');button.disabled=true;button.textContent='Checking session…';try{await protectedReview()}catch(_){$('checkout-feedback').textContent='Could not reach the shop host. Check that its server is running.';$('checkout-feedback').className='feedback error'}finally{button.disabled=false;button.innerHTML='Continue to protected review <span>→</span>'}};$('step-verify').onclick=async()=>{const button=$('step-verify');const code=$('step-code').value;button.disabled=true;button.textContent='Verifying…';try{const step=await call('/api/step-up',{code});if(!step.r.ok){$('checkout-feedback').textContent=typeof step.data.detail==='string'?step.data.detail:step.data.detail?.message||'Authenticator verification failed.';$('checkout-feedback').className='feedback error';return}csrf=step.data.csrf_token;$('step-code').value='';await protectedReview()}catch(_){$('checkout-feedback').textContent='Could not verify with the shop host.';$('checkout-feedback').className='feedback error'}finally{button.disabled=false;button.textContent='Verify and retry'}};$('step-code').addEventListener('input',e=>e.target.value=e.target.value.replace(/\D/g,'').slice(0,6));$('code').addEventListener('input',e=>e.target.value=e.target.value.replace(/\D/g,'').slice(0,6));$('step-code').addEventListener('keydown',e=>{if(e.key==='Enter')$('step-verify').click()});renderCart();void init();
</script></body></html>"""
