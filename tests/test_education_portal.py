import base64
import hashlib
import hmac
import importlib
import os
import struct
import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient


PORTAL_TOTP = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
ADMIN_TOTP = "KRSXG5DSNFXGOIDBEBTG64TMMQ======"


def _totp(secret, timestamp=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int((time.time() if timestamp is None else timestamp) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return "{:06d}".format(number % 1_000_000)


class FakeOrganizationControl:
    def __init__(self):
        self.control_mode = "monitor"
        self.control_version = 1
        self.acknowledgements = []
        self.decisions = []

    def get_control(self):
        return {
            "app_id": "education-portal-test",
            "control_mode": self.control_mode,
            "control_version": self.control_version,
        }

    def acknowledge(self, version, status, message):
        self.acknowledgements.append((version, status, message))
        return {"accepted": True}

    def report_decision(self, event_id, route, decision, changed_signals):
        self.decisions.append((event_id, route, decision, changed_signals))
        return {"accepted": True}


class EducationPortalIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix="contextlatch-education-portal-")
        settings = {
            "CONTEXTLATCH_INSTANCE": cls.directory.name,
            "CONTEXTLATCH_EDU_DATABASE": str(Path(cls.directory.name) / "portal.sqlite3"),
            "CONTEXTLATCH_EDU_COOKIE_KEY": "education-portal-test-cookie-key-never-use-in-production",
            "CONTEXTLATCH_EDU_TOTP_SECRET": PORTAL_TOTP,
            "CONTEXTLATCH_EDU_USERNAME": "integration-student",
            "CONTEXTLATCH_EDU_PASSWORD": "education-test-password",
            "CONTEXTLATCH_CONTROL_URL": "http://127.0.0.1:8000",
            "CONTEXTLATCH_APP_ID": "education-portal-test",
            "CONTEXTLATCH_APP_KEY": "education-portal-test-app-key-long-enough",
            "CONTEXTLATCH_EDU_ADMIN_USERNAME": "campus-admin",
            "CONTEXTLATCH_EDU_ADMIN_PASSWORD": "administrator-test-password",
            "CONTEXTLATCH_EDU_ADMIN_TOTP_SECRET": ADMIN_TOTP,
        }
        cls.previous_environment = {key: os.environ.get(key) for key in settings}
        os.environ.update(settings)
        try:
            cls.portal = importlib.import_module("examples.education_portal")
        finally:
            for key, value in cls.previous_environment.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        cls.control = FakeOrganizationControl()
        cls.portal._control_client = cls.control
        cls.client = TestClient(cls.portal.app)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def setUp(self):
        self.control.control_mode = "monitor"

    def test_portal_auth_academic_data_and_organization_controls(self):
        page = self.client.get("/")
        self.assertEqual(page.status_code, 200)
        self.assertIn("<title>Meridian · University Campus</title>", page.text)
        self.assertIn('data-panel="workspace"', page.text)
        self.assertIn('id="login-view" class="login-shell"', page.text)
        self.assertIn('id="signup-form"', page.text)
        self.assertIn('data-panel="schedule"', page.text)
        self.assertIn('data-panel="resources"', page.text)

        status = self.client.get("/api/portal/status")
        self.assertEqual(status.status_code, 200)
        self.assertTrue(status.json()["connected"])
        self.assertEqual(status.json()["app_id"], "education-portal-test")
        self.assertEqual(status.json()["console_url"], "http://127.0.0.1:8000")

        login = self.client.post(
            "/api/auth/login",
            json={
                "username": "integration-student",
                "password": "education-test-password",
                "code": _totp(PORTAL_TOTP),
            },
        )
        self.assertEqual(login.status_code, 200, login.text)
        csrf = login.json()["csrf_token"]

        dashboard = self.client.get("/api/portal/dashboard")
        self.assertEqual(dashboard.status_code, 200, dashboard.text)
        self.assertTrue(dashboard.json()["contextlatch_protected"])
        self.assertGreater(dashboard.json()["papers_available"], 0)
        self.assertEqual(len(dashboard.json()["featured_papers"]), 3)
        self.assertTrue(self.control.acknowledgements)
        self.assertTrue(self.control.decisions)

        self.control.control_mode = "step_up"
        self.control.control_version += 1
        blocked = self.client.get("/api/portal/dashboard")
        self.assertEqual(blocked.status_code, 428)
        self.assertEqual(
            blocked.json()["detail"]["code"],
            "ORGANIZATION_STEP_UP_REQUIRED",
        )
        step_up = self.client.post(
            "/api/auth/step-up",
            json={"code": _totp(PORTAL_TOTP, time.time() + 30)},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(step_up.status_code, 200, step_up.text)
        csrf = step_up.json()["csrf_token"]
        self.assertEqual(self.client.get("/api/portal/dashboard").status_code, 200)

        papers = self.client.get("/api/portal/papers")
        self.assertEqual(papers.status_code, 200)
        paper_id = papers.json()["papers"][0]["paper_id"]
        paper = self.client.get("/api/portal/papers/" + paper_id)
        self.assertEqual(paper.status_code, 200)
        answers = {question["id"]: 0 for question in paper.json()["questions"]}

        self.control.control_mode = "restrict_sensitive"
        self.control.control_version += 1
        restricted = self.client.post(
            "/api/portal/attempts",
            json={"paper_id": paper_id, "answers": answers, "csrf_token": csrf},
        )
        self.assertEqual(restricted.status_code, 403)
        self.assertEqual(
            restricted.json()["detail"]["code"],
            "ORGANIZATION_ACTION_RESTRICTED",
        )

        self.control.control_mode = "monitor"
        self.control.control_version += 1
        attempt = self.client.post(
            "/api/portal/attempts",
            json={"paper_id": paper_id, "answers": answers, "csrf_token": csrf},
        )
        self.assertEqual(attempt.status_code, 200, attempt.text)
        results = self.client.get("/api/portal/attempts")
        self.assertEqual(results.status_code, 200)
        self.assertEqual(len(results.json()["attempts"]), 1)

        self.control.control_mode = "revoke_sessions"
        self.control.control_version += 1
        revoked = self.client.get("/api/portal/dashboard")
        self.assertEqual(revoked.status_code, 401)
        self.assertEqual(revoked.json()["detail"]["code"], "SESSION_REVOKED")
        self.assertEqual(self.client.get("/api/portal/attempts").status_code, 401)

    def test_student_signup_authenticator_enrollment_and_learning_pages(self):
        username = "new-student-{}".format(int(time.time()))
        signup = self.client.post(
            "/api/auth/signup",
            json={"username": username, "password": "student-password-123"},
        )
        self.assertEqual(signup.status_code, 200, signup.text)
        setup = signup.json()
        self.assertEqual(setup["username"], username)
        self.assertIn(setup["totp_secret"], setup["otpauth_uri"])

        invalid_activation = self.client.post(
            "/api/auth/signup/verify",
            json={"username": username, "code": "000000"},
        )
        self.assertEqual(invalid_activation.status_code, 401)
        activation = self.client.post(
            "/api/auth/signup/verify",
            json={"username": username, "code": _totp(setup["totp_secret"])},
        )
        self.assertEqual(activation.status_code, 200, activation.text)

        login = self.client.post(
            "/api/auth/login",
            json={
                "username": username,
                "password": "student-password-123",
                "code": _totp(setup["totp_secret"], time.time() + 30),
            },
        )
        self.assertEqual(login.status_code, 200, login.text)
        dashboard = self.client.get("/api/portal/dashboard")
        self.assertEqual(dashboard.status_code, 200, dashboard.text)
        self.assertEqual(dashboard.json()["student"]["name"], username.replace("-", " ").title())
        self.assertGreaterEqual(len(dashboard.json()["courses"]), 8)
        self.assertGreaterEqual(dashboard.json()["papers_available"], 11)
        self.assertEqual(dashboard.json()["role"], "student")

        for endpoint, key, minimum in (
            ("/api/portal/schedule", "events", 5),
            ("/api/portal/resources", "resources", 8),
            ("/api/portal/announcements", "announcements", 3),
        ):
            response = self.client.get(endpoint)
            self.assertEqual(response.status_code, 200, response.text)
            self.assertGreaterEqual(len(response.json()[key]), minimum)

        csrf = login.json()["csrf_token"]
        logout = self.client.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(logout.status_code, 200, logout.text)
        self.assertEqual(self.client.get("/api/portal/dashboard").status_code, 401)

    def test_staff_invitations_role_permissions_and_student_service_requests(self):
        admin = TestClient(self.portal.app)
        admin_login = admin.post(
            "/api/auth/login",
            json={
                "username": "campus-admin",
                "password": "administrator-test-password",
                "code": _totp(ADMIN_TOTP),
            },
        )
        self.assertEqual(admin_login.status_code, 200, admin_login.text)
        self.assertEqual(admin_login.json()["role"], "administrator")
        admin_headers = {"X-CSRF-Token": admin_login.json()["csrf_token"]}

        staff_invite = admin.post(
            "/api/portal/admin/invitations",
            json={
                "role": "staff",
                "full_name": "Asha Campus",
                "department": "Student Services",
            },
            headers=admin_headers,
        )
        self.assertEqual(staff_invite.status_code, 200, staff_invite.text)
        staff_code = staff_invite.json()["invitation_code"]
        forged_admin = admin.post(
            "/api/portal/admin/invitations",
            json={
                "role": "administrator",
                "full_name": "Unprovisioned Admin",
                "department": "Leadership",
            },
            headers=admin_headers,
        )
        self.assertEqual(forged_admin.status_code, 403)

        staff_username = "asha-campus"
        staff_setup = admin.post(
            "/api/auth/signup",
            json={
                "username": staff_username,
                "password": "campus-staff-password",
                "invitation_code": staff_code,
            },
        )
        self.assertEqual(staff_setup.status_code, 200, staff_setup.text)
        self.assertEqual(staff_setup.json()["role"], "staff")
        reused_invitation = admin.post(
            "/api/auth/signup",
            json={
                "username": "second-staff",
                "password": "another-staff-password",
                "invitation_code": staff_code,
            },
        )
        self.assertEqual(reused_invitation.status_code, 400)
        staff_activation = admin.post(
            "/api/auth/signup/verify",
            json={
                "username": staff_username,
                "code": _totp(staff_setup.json()["totp_secret"]),
            },
        )
        self.assertEqual(staff_activation.status_code, 200, staff_activation.text)

        student = TestClient(self.portal.app)
        student_setup = student.post(
            "/api/auth/signup",
            json={
                "username": "service-student",
                "password": "student-service-password",
                "role": "administrator",
            },
        )
        self.assertEqual(student_setup.status_code, 200, student_setup.text)
        self.assertEqual(student_setup.json()["role"], "student")
        student_activation = student.post(
            "/api/auth/signup/verify",
            json={
                "username": "service-student",
                "code": _totp(student_setup.json()["totp_secret"]),
            },
        )
        self.assertEqual(student_activation.status_code, 200)
        student_login = student.post(
            "/api/auth/login",
            json={
                "username": "service-student",
                "password": "student-service-password",
                "code": _totp(student_setup.json()["totp_secret"], time.time() + 30),
            },
        )
        self.assertEqual(student_login.status_code, 200, student_login.text)
        student_headers = {"X-CSRF-Token": student_login.json()["csrf_token"]}
        service_request = student.post(
            "/api/portal/requests",
            json={
                "category": "ACADEMIC",
                "subject": "Advising appointment",
                "description": "I would like to discuss my course selection.",
            },
            headers=student_headers,
        )
        self.assertEqual(service_request.status_code, 200, service_request.text)
        self.assertEqual(
            student.get("/api/portal/admin/overview").status_code, 403
        )
        self.assertEqual(
            student.get("/api/portal/admin/accounts").status_code, 403
        )
        self.assertEqual(
            student.post(
                "/api/portal/announcements",
                json={
                    "title": "Unauthorized campus notice",
                    "body": "Students cannot publish official notices.",
                    "category": "CAMPUS",
                },
                headers=student_headers,
            ).status_code,
            403,
        )

        staff = TestClient(self.portal.app)
        staff_login = staff.post(
            "/api/auth/login",
            json={
                "username": staff_username,
                "password": "campus-staff-password",
                "code": _totp(staff_setup.json()["totp_secret"], time.time() + 30),
            },
        )
        self.assertEqual(staff_login.status_code, 200, staff_login.text)
        staff_headers = {"X-CSRF-Token": staff_login.json()["csrf_token"]}
        staff_queue = staff.get("/api/portal/requests")
        self.assertEqual(staff_queue.status_code, 200, staff_queue.text)
        self.assertEqual(len(staff_queue.json()["requests"]), 1)
        self.assertEqual(staff.get("/api/portal/attempts").status_code, 403)
        request_id = service_request.json()["request_id"]
        updated = staff.patch(
            "/api/portal/requests/{}".format(request_id),
            json={"status": "in_progress"},
            headers=staff_headers,
        )
        self.assertEqual(updated.status_code, 200, updated.text)
        self.assertEqual(updated.json()["status"], "in_progress")
        self.assertEqual(
            staff.get("/api/portal/admin/accounts").status_code, 403
        )

        student_paper = student.get("/api/portal/papers")
        paper_id = student_paper.json()["papers"][0]["paper_id"]
        paper = student.get("/api/portal/papers/{}".format(paper_id)).json()
        attempt = student.post(
            "/api/portal/attempts",
            json={
                "paper_id": paper_id,
                "answers": {question["id"]: 0 for question in paper["questions"]},
                "csrf_token": student_login.json()["csrf_token"],
            },
        )
        self.assertEqual(attempt.status_code, 200, attempt.text)
        student.post(
            "/api/auth/logout",
            headers={"X-CSRF-Token": student_login.json()["csrf_token"]},
        )
        with self.portal._connect() as database:
            database.execute(
                "UPDATE edu_students SET totp_counter=-1 WHERE username='service-student'"
            )
        second_login = student.post(
            "/api/auth/login",
            json={
                "username": "service-student",
                "password": "student-service-password",
                "code": _totp(student_setup.json()["totp_secret"], time.time() + 30),
            },
        )
        self.assertEqual(second_login.status_code, 200, second_login.text)
        self.assertEqual(len(student.get("/api/portal/attempts").json()["attempts"]), 1)
        deactivated = admin.post(
            "/api/portal/admin/accounts/service-student/status",
            json={"active": False},
            headers=admin_headers,
        )
        self.assertEqual(deactivated.status_code, 200, deactivated.text)
        self.assertEqual(student.get("/api/portal/attempts").status_code, 401)

        faculty_invite = admin.post(
            "/api/portal/admin/invitations",
            json={
                "role": "faculty",
                "full_name": "Dr. Mira Sen",
                "department": "Computer Science",
            },
            headers=admin_headers,
        ).json()
        faculty_setup = admin.post(
            "/api/auth/signup",
            json={
                "username": "mira-faculty",
                "password": "faculty-account-password",
                "invitation_code": faculty_invite["invitation_code"],
            },
        ).json()
        faculty_activation = admin.post(
            "/api/auth/signup/verify",
            json={
                "username": "mira-faculty",
                "code": _totp(faculty_setup["totp_secret"]),
            },
        )
        self.assertEqual(faculty_activation.status_code, 200)
        faculty = TestClient(self.portal.app)
        faculty_login = faculty.post(
            "/api/auth/login",
            json={
                "username": "mira-faculty",
                "password": "faculty-account-password",
                "code": _totp(faculty_setup["totp_secret"], time.time() + 30),
            },
        )
        self.assertEqual(faculty_login.status_code, 200, faculty_login.text)
        faculty_headers = {"X-CSRF-Token": faculty_login.json()["csrf_token"]}
        course_notice = faculty.post(
            "/api/portal/announcements",
            json={
                "title": "Computer science office hours",
                "body": "Bring course questions to the scheduled student office hour.",
                "category": "COURSE",
            },
            headers=faculty_headers,
        )
        self.assertEqual(course_notice.status_code, 200, course_notice.text)
        institution_notice = faculty.post(
            "/api/portal/announcements",
            json={
                "title": "Institution-wide policy update",
                "body": "Faculty cannot issue institution-wide policy notices.",
                "category": "CAMPUS",
            },
            headers=faculty_headers,
        )
        self.assertEqual(institution_notice.status_code, 403)
        self.assertEqual(faculty.get("/api/portal/requests").status_code, 403)

        chancellor_invite = admin.post(
            "/api/portal/admin/invitations",
            json={
                "role": "chancellor",
                "full_name": "Dr. Sam Rao",
                "department": "University Leadership",
            },
            headers=admin_headers,
        ).json()
        chancellor_setup = admin.post(
            "/api/auth/signup",
            json={
                "username": "sam-chancellor",
                "password": "chancellor-account-password",
                "invitation_code": chancellor_invite["invitation_code"],
            },
        ).json()
        chancellor_activation = admin.post(
            "/api/auth/signup/verify",
            json={
                "username": "sam-chancellor",
                "code": _totp(chancellor_setup["totp_secret"]),
            },
        )
        self.assertEqual(chancellor_activation.status_code, 200)
        chancellor = TestClient(self.portal.app)
        chancellor_login = chancellor.post(
            "/api/auth/login",
            json={
                "username": "sam-chancellor",
                "password": "chancellor-account-password",
                "code": _totp(chancellor_setup["totp_secret"], time.time() + 30),
            },
        )
        self.assertEqual(chancellor_login.status_code, 200, chancellor_login.text)
        self.assertEqual(chancellor_login.json()["role"], "chancellor")
        institutional_view = chancellor.get("/api/portal/admin/overview")
        self.assertEqual(institutional_view.status_code, 200, institutional_view.text)
        self.assertEqual(
            chancellor.get("/api/portal/admin/accounts").status_code, 403
        )
        chancellor_headers = {
            "X-CSRF-Token": chancellor_login.json()["csrf_token"]
        }
        escalate_role = chancellor.post(
            "/api/portal/admin/invitations",
            json={
                "role": "chancellor",
                "full_name": "Another Chancellor",
                "department": "University Leadership",
            },
            headers=chancellor_headers,
        )
        self.assertEqual(escalate_role.status_code, 403)
        self.assertEqual(
            chancellor.patch(
                "/api/portal/requests/{}".format(request_id),
                json={"status": "resolved"},
                headers=chancellor_headers,
            ).status_code,
            403,
        )


if __name__ == "__main__":
    unittest.main()
