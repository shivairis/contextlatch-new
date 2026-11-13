"""Run an isolated, in-process SessionLock stolen-cookie replay demonstration.

This script uses Flask's test client and a temporary database. It does not
start a network server, contact an external site, or read a browser cookie.
"""

import os
import re
import sys
import tempfile


def csrf_token(response):
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    if not match:
        raise RuntimeError("Could not find a CSRF token in the local form response.")
    return match.group(1).decode("ascii")


def run():
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if project_root not in sys.path:
        sys.path.insert(0, project_root)
    with tempfile.TemporaryDirectory(prefix="sessionlock-replay-lab-") as directory:
        os.environ.update(
            {
                "SESSIONLOCK_ENV": "local",
                "SESSIONLOCK_SECRET_KEY": "isolated-replay-lab-key-not-for-use-outside-this-process",
                "SESSIONLOCK_UI_USERNAME": "replay-lab-user",
                "SESSIONLOCK_UI_PASSWORD": "replay-lab-password-only",
                "SESSIONLOCK_UI_TOTP_SECRET": "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
                "SESSIONLOCK_DATABASE_PATH": os.path.join(directory, "lab.sqlite3"),
                "SESSIONLOCK_GEOIP_DATABASE_PATH": "",
                "SESSIONLOCK_TRUSTED_PROXY_HOPS": "1",
            }
        )

        import legacy_flask_app as demo_app

        demo_app.app.config.update(TESTING=True)
        demo_app.session_lock.store = demo_app.SQLiteSessionStore(
            os.path.join(directory, "lab.sqlite3")
        )

        victim = demo_app.app.test_client()
        sign_in = victim.get("/")
        password_response = victim.post(
            "/",
            data={
                "csrf_token": csrf_token(sign_in),
                "username": "replay-lab-user",
                "password": "replay-lab-password-only",
            },
            follow_redirects=True,
        )
        login_response = victim.post(
            "/login/verify",
            data={
                "csrf_token": csrf_token(password_response),
                "code": demo_app.totp_code(demo_app.TOTP_SECRET),
            },
            follow_redirects=True,
        )
        if login_response.status_code != 200 or b"Session overview" not in login_response.data:
            raise RuntimeError("The isolated password plus TOTP sign-in did not complete.")

        session_cookie = victim.get_cookie(demo_app.app.config["SESSION_COOKIE_NAME"])
        if session_cookie is None:
            raise RuntimeError("Flask did not issue the isolated session cookie.")

        replay = demo_app.app.test_client()
        replay.set_cookie(
            demo_app.app.config["SESSION_COOKIE_NAME"],
            session_cookie.value,
            domain=session_cookie.domain,
        )
        same_context = replay.get("/dashboard")
        if same_context.status_code != 200:
            raise RuntimeError("Expected same-context replay control to reach protected route.")

        changed_context = replay.get(
            "/dashboard",
            headers={
                "User-Agent": "SessionLock isolated replay-lab browser",
                "X-Forwarded-For": "8.8.8.8",
            },
        )
        if changed_context.status_code != 403:
            raise RuntimeError("Changed-context replay did not trigger session revocation.")

        victim_after_replay = victim.get("/dashboard")
        if victim_after_replay.status_code != 403:
            raise RuntimeError("Server-side revocation did not affect the original session.")

        print("SessionLock controlled stolen-cookie replay lab")
        print("- Password + TOTP sign-in: accepted; baseline captured after MFA")
        print("- Copied cookie, matching context: %d; request allowed" % same_context.status_code)
        print("- Copied cookie, changed IP and User-Agent: %d; session revoked" % changed_context.status_code)
        print("- Original browser after server-side revocation: %d; session rejected" % victim_after_replay.status_code)
        print("- Scope: local Flask test clients and temporary SQLite only; no live attacker or browser cookie")


if __name__ == "__main__":
    run()
