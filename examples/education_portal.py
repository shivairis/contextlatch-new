"""Standalone Meridian Campus portal protected by the ContextLatch host adapter."""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from contextlatch import ContextLatchMiddleware, OrganizationControlClient, SessionContextGate


logger = logging.getLogger("contextlatch.education-portal")
PROJECT_ROOT = Path(__file__).resolve().parents[1]
INSTANCE = Path(os.environ.get("CONTEXTLATCH_INSTANCE", PROJECT_ROOT / "instance"))
DATABASE = Path(os.environ.get("CONTEXTLATCH_EDU_DATABASE", INSTANCE / "education-portal.sqlite3"))
CONSOLE_URL = os.environ.get("CONTEXTLATCH_CONTROL_URL", "http://127.0.0.1:8000").rstrip("/")
APP_ID = os.environ.get("CONTEXTLATCH_APP_ID", "")
APP_KEY = os.environ.get("CONTEXTLATCH_APP_KEY", "")
USERNAME = os.environ.get("CONTEXTLATCH_EDU_USERNAME", "student")
PASSWORD = os.environ.get("CONTEXTLATCH_EDU_PASSWORD", "study-demo-only")
ADMIN_USERNAME = os.environ.get("CONTEXTLATCH_EDU_ADMIN_USERNAME", "").strip()
ADMIN_PASSWORD = os.environ.get("CONTEXTLATCH_EDU_ADMIN_PASSWORD", "")
ADMIN_TOTP_SECRET = os.environ.get("CONTEXTLATCH_EDU_ADMIN_TOTP_SECRET", "").strip()
COOKIE_KEY = os.environ.get("CONTEXTLATCH_EDU_COOKIE_KEY", "")
COOKIE_KEY_PATH = INSTANCE / "education-portal-cookie.secret"
TOTP_SECRET_PATH = INSTANCE / "education-portal-totp.secret"
HTTPS_COOKIES = bool(os.environ.get("RENDER")) or os.environ.get(
    "CONTEXTLATCH_EDU_HTTPS", "0"
).lower() in {"1", "true", "yes"}


def _private_secret(path, generator):
    INSTANCE.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        value = path.read_text(encoding="ascii").strip()
    else:
        value = generator()
        try:
            os.write(descriptor, value.encode("ascii"))
        finally:
            os.close(descriptor)
    if path.stat().st_mode & 0o077:
        os.chmod(path, 0o600)
    return value


if not COOKIE_KEY:
    COOKIE_KEY = _private_secret(COOKIE_KEY_PATH, lambda: secrets.token_urlsafe(48))
if len(COOKIE_KEY) < 32:
    raise RuntimeError("CONTEXTLATCH_EDU_COOKIE_KEY must contain at least 32 characters.")
if any((ADMIN_USERNAME, ADMIN_PASSWORD, ADMIN_TOTP_SECRET)) and not all(
    (ADMIN_USERNAME, ADMIN_PASSWORD, ADMIN_TOTP_SECRET)
):
    raise RuntimeError(
        "Configure CONTEXTLATCH_EDU_ADMIN_USERNAME, CONTEXTLATCH_EDU_ADMIN_PASSWORD, "
        "and CONTEXTLATCH_EDU_ADMIN_TOTP_SECRET together."
    )
if ADMIN_PASSWORD and len(ADMIN_PASSWORD) < 12:
    raise RuntimeError("CONTEXTLATCH_EDU_ADMIN_PASSWORD must contain at least 12 characters.")
if ADMIN_TOTP_SECRET:
    try:
        base64.b32decode(
            ADMIN_TOTP_SECRET + "=" * (-len(ADMIN_TOTP_SECRET) % 8)
        )
    except Exception as error:
        raise RuntimeError(
            "CONTEXTLATCH_EDU_ADMIN_TOTP_SECRET must be a valid Base32 value."
        ) from error
TOTP_SECRET = os.environ.get("CONTEXTLATCH_EDU_TOTP_SECRET", "").strip()
if not TOTP_SECRET:
    TOTP_SECRET = _private_secret(
        TOTP_SECRET_PATH,
        lambda: base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("="),
    )
try:
    base64.b32decode(TOTP_SECRET + "=" * (-len(TOTP_SECRET) % 8))
except Exception as error:
    raise RuntimeError("CONTEXTLATCH_EDU_TOTP_SECRET must be a valid Base32 value.") from error
DATABASE.parent.mkdir(parents=True, exist_ok=True)


def _connect():
    database = sqlite3.connect(str(DATABASE), timeout=10)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys=ON")
    return database


COURSES = (
    ("cs101", "Computer Science", "Foundations of Computing", "Prof. Meera Rao", 82, "#6b7ed8"),
    ("ma102", "Mathematics", "Discrete Mathematics", "Dr. Arjun Nair", 76, "#d28c55"),
    ("ph103", "Physics", "Applied Physics", "Prof. Sara Thomas", 89, "#4f9d83"),
    ("ee104", "Electronics", "Digital Systems", "Dr. Kiran Shah", 91, "#9a72bd"),
    ("cs205", "Computer Science", "Data Structures & Algorithms", "Prof. Devika Menon", 87, "#d07869"),
    ("cs206", "Computer Science", "Database Systems", "Dr. Nikhil Bose", 79, "#5289a0"),
    ("ma204", "Mathematics", "Probability & Statistics", "Prof. Ananya Iyer", 84, "#b18a45"),
    ("hs201", "Humanities", "Technical Communication", "Dr. Kavya Pillai", 93, "#8d739b"),
)
PAPERS = (
    {
        "id": "cs101-midterm",
        "course_id": "cs101",
        "title": "Foundations · Mid-semester",
        "kind": "MID-SEMESTER",
        "date": "2026-10-18",
        "duration": 30,
        "questions": [
            {"id": "q1", "prompt": "Which structure follows the last-in, first-out rule?", "options": ["Queue", "Stack", "Tree", "Graph"], "answer": 1},
            {"id": "q2", "prompt": "What is the worst-case time complexity of binary search on a sorted array?", "options": ["O(1)", "O(log n)", "O(n)", "O(n log n)"], "answer": 1},
            {"id": "q3", "prompt": "Which representation is commonly used for a sparse graph?", "options": ["Adjacency list", "Dense matrix only", "Stack frame", "Hash collision"], "answer": 0},
        ],
    },
    {
        "id": "ma102-practice",
        "course_id": "ma102",
        "title": "Discrete Mathematics · Practice set",
        "kind": "PRACTICE",
        "date": "2026-10-12",
        "duration": 25,
        "questions": [
            {"id": "q1", "prompt": "How many elements are in the power set of a 3-element set?", "options": ["3", "6", "8", "9"], "answer": 2},
            {"id": "q2", "prompt": "A relation that is reflexive, symmetric, and transitive is an…", "options": ["Equivalence relation", "Partial function", "Directed path", "Injective map"], "answer": 0},
            {"id": "q3", "prompt": "What is the contrapositive of P implies Q?", "options": ["Q implies P", "Not P implies not Q", "Not Q implies not P", "P and not Q"], "answer": 2},
        ],
    },
    {
        "id": "ph103-final",
        "course_id": "ph103",
        "title": "Applied Physics · Previous paper",
        "kind": "END-SEMESTER",
        "date": "2026-09-26",
        "duration": 35,
        "questions": [
            {"id": "q1", "prompt": "The SI unit of magnetic flux is…", "options": ["Tesla", "Weber", "Henry", "Gauss"], "answer": 1},
            {"id": "q2", "prompt": "Which quantity is conserved in an ideal isolated collision?", "options": ["Momentum", "Kinetic energy in every collision", "Temperature", "Volume"], "answer": 0},
            {"id": "q3", "prompt": "The dimensions of Planck's constant are…", "options": ["MLT⁻¹", "ML²T⁻¹", "ML²T⁻²", "M⁰L⁰T⁰"], "answer": 1},
        ],
    },
    {
        "id": "cs101-practice",
        "course_id": "cs101",
        "title": "Computing foundations · Practice",
        "kind": "PRACTICE",
        "date": "2026-11-18",
        "duration": 25,
        "questions": [
            {"id": "q1", "prompt": "Which component executes program instructions?", "options": ["CPU", "Monitor", "Keyboard", "Router"], "answer": 0},
            {"id": "q2", "prompt": "What does RAM primarily provide?", "options": ["Long-term archive", "Temporary working memory", "Network routing", "Power regulation"], "answer": 1},
            {"id": "q3", "prompt": "Which numeral system uses base 2?", "options": ["Decimal", "Octal", "Binary", "Hexadecimal"], "answer": 2},
        ],
    },
    {
        "id": "ma102-relations",
        "course_id": "ma102",
        "title": "Relations and functions · Practice",
        "kind": "PRACTICE",
        "date": "2026-11-20",
        "duration": 25,
        "questions": [
            {"id": "q1", "prompt": "A function assigns each input…", "options": ["At least two outputs", "Exactly one output", "No output", "Only a negative output"], "answer": 1},
            {"id": "q2", "prompt": "Which relation is both symmetric and antisymmetric?", "options": ["Equality", "Less-than", "Subset", "Divisibility"], "answer": 0},
            {"id": "q3", "prompt": "The composition of two bijections is…", "options": ["Always constant", "A bijection", "Never defined", "Always many-to-one"], "answer": 1},
        ],
    },
    {
        "id": "ph103-waves",
        "course_id": "ph103",
        "title": "Waves and optics · Revision",
        "kind": "PRACTICE",
        "date": "2026-11-22",
        "duration": 30,
        "questions": [
            {"id": "q1", "prompt": "Wave speed equals…", "options": ["Frequency × wavelength", "Frequency ÷ wavelength", "Wavelength ÷ amplitude", "Period × amplitude"], "answer": 0},
            {"id": "q2", "prompt": "The SI unit of frequency is…", "options": ["Joule", "Hertz", "Watt", "Newton"], "answer": 1},
            {"id": "q3", "prompt": "Light changes direction at a boundary due to…", "options": ["Diffraction", "Polarization", "Refraction", "Interference"], "answer": 2},
        ],
    },
    {
        "id": "ee104-logic",
        "course_id": "ee104",
        "title": "Digital logic · Problem set",
        "kind": "PRACTICE",
        "date": "2026-11-24",
        "duration": 30,
        "questions": [
            {"id": "q1", "prompt": "An AND gate outputs 1 when…", "options": ["Any input is 1", "All inputs are 1", "All inputs are 0", "Inputs differ"], "answer": 1},
            {"id": "q2", "prompt": "A NOT gate is also called an…", "options": ["Inverter", "Adder", "Encoder", "Latch"], "answer": 0},
            {"id": "q3", "prompt": "A half adder produces…", "options": ["Sum and carry", "Only carry", "Three outputs", "A clock signal"], "answer": 0},
        ],
    },
    {
        "id": "cs205-algorithms",
        "course_id": "cs205",
        "title": "Algorithms · Mid-semester",
        "kind": "MID-SEMESTER",
        "date": "2026-11-26",
        "duration": 35,
        "questions": [
            {"id": "q1", "prompt": "A stack removes items in which order?", "options": ["FIFO", "LIFO", "Sorted order", "Random order"], "answer": 1},
            {"id": "q2", "prompt": "Average lookup in a balanced binary search tree is…", "options": ["O(1)", "O(log n)", "O(n²)", "O(2ⁿ)"], "answer": 1},
            {"id": "q3", "prompt": "Breadth-first search commonly uses a…", "options": ["Queue", "Stack only", "Heap only", "Hash function"], "answer": 0},
        ],
    },
    {
        "id": "cs206-databases",
        "course_id": "cs206",
        "title": "Database systems · Practice",
        "kind": "PRACTICE",
        "date": "2026-11-28",
        "duration": 30,
        "questions": [
            {"id": "q1", "prompt": "A primary key uniquely identifies a…", "options": ["Database server", "Table row", "Column type", "SQL query"], "answer": 1},
            {"id": "q2", "prompt": "Which SQL clause filters grouped results?", "options": ["WHERE", "ORDER BY", "HAVING", "LIMIT"], "answer": 2},
            {"id": "q3", "prompt": "Atomicity is the A in…", "options": ["ACID", "CRUD", "CAP", "HTTP"], "answer": 0},
        ],
    },
    {
        "id": "ma204-probability",
        "course_id": "ma204",
        "title": "Probability distributions · Practice",
        "kind": "PRACTICE",
        "date": "2026-11-30",
        "duration": 25,
        "questions": [
            {"id": "q1", "prompt": "The probabilities of all outcomes in a sample space sum to…", "options": ["0", "0.5", "1", "The sample size"], "answer": 2},
            {"id": "q2", "prompt": "For a fair coin, the probability of heads is…", "options": ["0", "0.25", "0.5", "1"], "answer": 2},
            {"id": "q3", "prompt": "The mean of a binomial distribution is…", "options": ["np", "n/p", "p/n", "n + p"], "answer": 0},
        ],
    },
    {
        "id": "hs201-communication",
        "course_id": "hs201",
        "title": "Technical communication · Review",
        "kind": "PRACTICE",
        "date": "2026-12-02",
        "duration": 20,
        "questions": [
            {"id": "q1", "prompt": "A concise technical abstract should primarily…", "options": ["Introduce the author", "Summarize purpose, method, and findings", "List every reference", "Repeat the title"], "answer": 1},
            {"id": "q2", "prompt": "Which source is most appropriate for a technical claim?", "options": ["An unverified post", "A peer-reviewed paper", "An anonymous comment", "A product slogan"], "answer": 1},
            {"id": "q3", "prompt": "In a formal report, headings should be…", "options": ["Consistent and descriptive", "Decorative only", "Entirely omitted", "Written as questions only"], "answer": 0},
        ],
    },
)


with _connect() as database:
    database.execute("PRAGMA journal_mode=WAL")
    database.executescript(
        """
        CREATE TABLE IF NOT EXISTS edu_sessions (
            sid_hash TEXT PRIMARY KEY,
            state TEXT NOT NULL,
            created_at REAL NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS edu_authenticator (
            username TEXT PRIMARY KEY,
            last_counter INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_students (
            username TEXT PRIMARY KEY,
            password_salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            totp_secret TEXT NOT NULL,
            totp_counter INTEGER NOT NULL DEFAULT -1,
            is_active INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            full_name TEXT NOT NULL DEFAULT '',
            department TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS edu_courses (
            course_id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            title TEXT NOT NULL,
            instructor TEXT NOT NULL,
            mark INTEGER NOT NULL,
            color TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_papers (
            paper_id TEXT PRIMARY KEY,
            course_id TEXT NOT NULL REFERENCES edu_courses(course_id),
            title TEXT NOT NULL,
            kind TEXT NOT NULL,
            exam_date TEXT NOT NULL,
            duration INTEGER NOT NULL,
            questions TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_attempts (
            attempt_id TEXT PRIMARY KEY,
            sid_hash TEXT NOT NULL,
            paper_id TEXT NOT NULL REFERENCES edu_papers(paper_id),
            score INTEGER NOT NULL,
            total INTEGER NOT NULL,
            answers TEXT NOT NULL,
            submitted_at REAL NOT NULL,
            username TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS edu_paper_access (
            access_id TEXT PRIMARY KEY,
            sid_hash TEXT NOT NULL,
            paper_id TEXT NOT NULL REFERENCES edu_papers(paper_id),
            opened_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_announcements (
            announcement_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            category TEXT NOT NULL,
            published_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_schedule (
            event_id TEXT PRIMARY KEY,
            course_id TEXT NOT NULL REFERENCES edu_courses(course_id),
            title TEXT NOT NULL,
            event_type TEXT NOT NULL,
            starts_at TEXT NOT NULL,
            location TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_resources (
            resource_id TEXT PRIMARY KEY,
            course_id TEXT NOT NULL REFERENCES edu_courses(course_id),
            title TEXT NOT NULL,
            resource_type TEXT NOT NULL,
            description TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS edu_invitations (
            invitation_id TEXT PRIMARY KEY,
            token_hash TEXT NOT NULL UNIQUE,
            role TEXT NOT NULL,
            full_name TEXT NOT NULL,
            department TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            accepted_at REAL
        );
        CREATE TABLE IF NOT EXISTS edu_service_requests (
            request_id TEXT PRIMARY KEY,
            username TEXT NOT NULL REFERENCES edu_students(username),
            category TEXT NOT NULL,
            subject TEXT NOT NULL,
            description TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'open',
            assigned_to TEXT NOT NULL DEFAULT '',
            created_at REAL NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_edu_students_username_nocase
            ON edu_students(username COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_edu_schedule_starts_at
            ON edu_schedule(starts_at);
        CREATE INDEX IF NOT EXISTS idx_edu_announcements_recent
            ON edu_announcements(published_at DESC);
        CREATE INDEX IF NOT EXISTS idx_edu_requests_status_recent
            ON edu_service_requests(status,updated_at DESC);
        """
    )
    student_columns = {
        row["name"] for row in database.execute("PRAGMA table_info(edu_students)")
    }
    for column, declaration in (
        ("role", "TEXT NOT NULL DEFAULT 'student'"),
        ("full_name", "TEXT NOT NULL DEFAULT ''"),
        ("department", "TEXT NOT NULL DEFAULT ''"),
    ):
        if column not in student_columns:
            database.execute(f"ALTER TABLE edu_students ADD COLUMN {column} {declaration}")
    database.execute(
        "UPDATE edu_students SET full_name=REPLACE(username,'-',' ') WHERE full_name=''"
    )
    attempt_columns = {
        row["name"] for row in database.execute("PRAGMA table_info(edu_attempts)")
    }
    if "username" not in attempt_columns:
        database.execute(
            "ALTER TABLE edu_attempts ADD COLUMN username TEXT NOT NULL DEFAULT ''"
        )
        for session in database.execute(
            "SELECT sid_hash,state FROM edu_sessions"
        ).fetchall():
            try:
                session_username = json.loads(session["state"]).get("username", "")
            except (TypeError, ValueError):
                session_username = ""
            if session_username:
                database.execute(
                    "UPDATE edu_attempts SET username=? WHERE sid_hash=?",
                    (session_username, session["sid_hash"]),
                )
    database.execute(
        """CREATE INDEX IF NOT EXISTS idx_edu_attempts_user_recent
           ON edu_attempts(username,submitted_at DESC)"""
    )
    database.execute("INSERT OR IGNORE INTO edu_authenticator(username,last_counter) VALUES(?,?)", (USERNAME, -1))
    legacy_salt = secrets.token_bytes(16)
    database.execute(
        "INSERT OR IGNORE INTO edu_students(username,password_salt,password_hash,totp_secret,totp_counter,is_active,created_at) VALUES(?,?,?,?,?,?,?)",
        (
            USERNAME, legacy_salt,
            hashlib.pbkdf2_hmac("sha256", PASSWORD.encode("utf-8"), legacy_salt, 310_000),
            TOTP_SECRET, -1, 1, time.time(),
        ),
    )
    database.execute(
        "UPDATE edu_students SET full_name=REPLACE(username,'-',' ') WHERE full_name=''"
    )
    if ADMIN_USERNAME:
        admin_salt = secrets.token_bytes(16)
        database.execute(
            """INSERT INTO edu_students
               (username,password_salt,password_hash,totp_secret,totp_counter,is_active,
                created_at,role,full_name,department)
               VALUES(?,?,?,?, -1,1,?,'administrator',?,'Institutional leadership')
               ON CONFLICT(username) DO UPDATE SET password_salt=excluded.password_salt,
               password_hash=excluded.password_hash,totp_secret=excluded.totp_secret,
               is_active=1,role='administrator',full_name=excluded.full_name""",
            (
                ADMIN_USERNAME,
                admin_salt,
                hashlib.pbkdf2_hmac(
                    "sha256", ADMIN_PASSWORD.encode("utf-8"), admin_salt, 310_000
                ),
                ADMIN_TOTP_SECRET,
                time.time(),
                ADMIN_USERNAME.replace("-", " ").title(),
            ),
        )
    for course in COURSES:
        database.execute(
            "INSERT OR IGNORE INTO edu_courses(course_id,name,title,instructor,mark,color) VALUES(?,?,?,?,?,?)",
            course,
        )
    for paper in PAPERS:
        database.execute(
            "INSERT OR IGNORE INTO edu_papers(paper_id,course_id,title,kind,exam_date,duration,questions) VALUES(?,?,?,?,?,?,?)",
            (
                paper["id"], paper["course_id"], paper["title"], paper["kind"],
                paper["date"], paper["duration"], json.dumps(paper["questions"], separators=(",", ":")),
            ),
        )
    announcements = (
        ("welcome-2026", "Welcome to the new semester", "Your course workspace is ready. Review the timetable and explore the practice papers before your first assessment.", "CAMPUS", "2026-11-09"),
        ("library-hours-2026", "Extended library hours", "The central learning commons is open until 10:00 PM on weekdays during the assessment period.", "CAMPUS", "2026-11-10"),
        ("cs205-lab-2026", "Algorithms lab groups published", "Review the course resources for the lab brief. Bring a laptop with a Python environment to your assigned session.", "COURSE", "2026-11-11"),
        ("wellbeing-2026", "Study break reminder", "Short breaks help maintain focus. Student support is available through the campus learning commons.", "WELLBEING", "2026-11-12"),
    )
    database.executemany(
        "INSERT OR IGNORE INTO edu_announcements(announcement_id,title,body,category,published_at) VALUES(?,?,?,?,?)",
        announcements,
    )
    schedule = (
        ("event-cs101", "cs101", "Foundations tutorial", "CLASS", "2026-11-16T09:00", "Engineering Block · Room 204"),
        ("event-ma102", "ma102", "Discrete mathematics lecture", "LECTURE", "2026-11-16T11:00", "Main Hall · Room 3"),
        ("event-cs205", "cs205", "Algorithm design lab", "LAB", "2026-11-17T14:00", "Computing Lab · C12"),
        ("event-ph103", "ph103", "Waves and optics workshop", "WORKSHOP", "2026-11-18T10:30", "Physics Studio · P04"),
        ("event-cs206", "cs206", "Database systems lecture", "LECTURE", "2026-11-19T09:30", "Engineering Block · Room 116"),
        ("event-ee104", "ee104", "Digital systems lab", "LAB", "2026-11-20T13:00", "Electronics Lab · E08"),
        ("event-ma204", "ma204", "Probability problem clinic", "TUTORIAL", "2026-11-21T10:00", "Learning Commons · L2"),
    )
    database.executemany(
        "INSERT OR IGNORE INTO edu_schedule(event_id,course_id,title,event_type,starts_at,location) VALUES(?,?,?,?,?,?)",
        schedule,
    )
    resources = (
        ("resource-cs101-notes", "cs101", "Computing foundations · lecture notes", "NOTES", "Core concepts, number systems, and an introduction to computational thinking."),
        ("resource-cs101-lab", "cs101", "Week 4 · Python lab brief", "LAB BRIEF", "Practice loops, functions, and simple input validation."),
        ("resource-ma102-guide", "ma102", "Discrete structures · revision guide", "REVISION", "A concise guide to sets, relations, functions, and proof techniques."),
        ("resource-ph103-formula", "ph103", "Applied physics · formula sheet", "REFERENCE", "Reference equations for mechanics, waves, and introductory optics."),
        ("resource-ee104-logic", "ee104", "Digital logic · gate reference", "REFERENCE", "Truth tables and Boolean identities for the current unit."),
        ("resource-cs205-lab", "cs205", "Algorithm design · lab brief", "LAB BRIEF", "Compare sorting strategies and explain their time complexity."),
        ("resource-cs206-schema", "cs206", "Relational design · worked examples", "WORKED EXAMPLES", "Keys, normalization, joins, and transaction examples."),
        ("resource-ma204-cheatsheet", "ma204", "Probability · distribution reference", "REFERENCE", "Discrete distributions, expected value, and variance."),
        ("resource-hs201-writing", "hs201", "Technical reports · writing checklist", "CHECKLIST", "A review checklist for structure, evidence, citations, and clarity."),
    )
    database.executemany(
        "INSERT OR IGNORE INTO edu_resources(resource_id,course_id,title,resource_type,description) VALUES(?,?,?,?,?)",
        resources,
    )


def _sid_hash(sid):
    return hmac.new(COOKIE_KEY.encode("utf-8"), sid.encode("utf-8"), hashlib.sha256).hexdigest()


def _totp_counter(code, secret=None):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    secret = TOTP_SECRET if secret is None else secret
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    current = int(time.time() // 30)
    for counter in (current - 1, current, current + 1):
        if counter < 0:
            continue
        digest = hmac.new(key, counter.to_bytes(8, "big"), hashlib.sha1).digest()
        offset = digest[-1] & 0x0F
        number = int.from_bytes(digest[offset:offset + 4], "big") & 0x7FFFFFFF
        if hmac.compare_digest(f"{number % 1_000_000:06d}", code):
            return counter
    return None


def _password_digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)


def _valid_totp(username, code, *, allow_pending=False):
    with _connect() as database:
        row = database.execute(
            "SELECT totp_counter,is_active,totp_secret FROM edu_students WHERE username=?",
            (username,),
        ).fetchone()
        if not row or (not row["is_active"] and not allow_pending):
            return False
        counter = _totp_counter(code, row["totp_secret"])
        if counter is None or counter <= row["totp_counter"]:
            return False
        database.execute(
            "UPDATE edu_students SET totp_counter=?,is_active=CASE WHEN ? THEN 1 ELSE is_active END WHERE username=?",
            (counter, int(allow_pending), username),
        )
    return True


gate = SessionContextGate(enable_client_sensor=True)
app = FastAPI(title="Meridian Campus Portal", version="2.0.0")
_control_client = None


def _client():
    global _control_client
    if not APP_ID or not APP_KEY:
        raise RuntimeError("This portal is not connected yet. Register it in ContextLatch Organization and configure its server-side app ID and key.")
    if _control_client is None:
        try:
            _control_client = OrganizationControlClient(CONSOLE_URL, APP_ID, APP_KEY, cache_seconds=1)
        except ValueError as error:
            raise RuntimeError("The portal's ContextLatch connection settings are invalid.") from error
    return _control_client


async def _resolve_host_session(request):
    sid = request.session.get("sid")
    if not sid:
        return None
    with _connect() as database:
        row = database.execute(
            "SELECT sid_hash,state,revoked,created_at FROM edu_sessions WHERE sid_hash=?",
            (_sid_hash(sid),),
        ).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        request.session.clear()
        return None
    return {"id": row["sid_hash"], **json.loads(row["state"])}


async def _revoke_host_session(record, request):
    with _connect() as database:
        database.execute("UPDATE edu_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
    request.session.clear()


async def _organization_control(request):
    control = await asyncio.to_thread(_client().get_control)
    if control["control_mode"] == "step_up" and request.session.get("org_step_up_version") == control["control_version"]:
        return {"control_mode": "monitor", "control_version": control["control_version"]}
    return control


async def _acknowledge_control(request, record, control, status, message):
    await asyncio.to_thread(_client().acknowledge, control["control_version"], status, message)


async def _revoke_all_sessions(request, record, control):
    with _connect() as database:
        database.execute("UPDATE edu_sessions SET revoked=1")
    request.session.clear()


async def _report_decision(request, record, decision):
    event_id = getattr(request.state, "contextlatch_event_id", None) or uuid.uuid4().hex
    changed = [
        signal for signal in decision.get("changes", [])
        if signal in {"ip", "browser", "operating_system", "transport", "client_sensor"}
    ]
    try:
        await asyncio.to_thread(
            _client().report_decision,
            event_id,
            request.url.path.strip("/").replace("/", ".")[:80] or "portal.home",
            decision["decision"],
            changed,
        )
    except Exception:
        logger.exception("Could not report the education portal's minimized ContextLatch decision.")
        raise


def _should_protect(request):
    return request.url.path.startswith("/api/portal/") and request.url.path != "/api/portal/status"


def _action_sensitivity(request):
    return "high" if request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"} else "normal"


app.add_middleware(
    ContextLatchMiddleware,
    session_resolver=_resolve_host_session,
    revoke_session=_revoke_host_session,
    gate=gate,
    on_decision=_report_decision,
    should_protect=_should_protect,
    action_sensitivity=_action_sensitivity,
    organization_control=_organization_control,
    organization_ack=_acknowledge_control,
    revoke_all_sessions=_revoke_all_sessions,
    excluded_paths=("/api/auth/login", "/api/auth/step-up", "/api/auth/logout"),
)
app.add_middleware(
    SessionMiddleware,
    secret_key=COOKIE_KEY,
    session_cookie="campus_portal_session",
    max_age=3600,
    same_site="lax",
    https_only=HTTPS_COOKIES,
)


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=6)


class SignupBody(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=12, max_length=128)
    full_name: str = Field(default="", max_length=120)
    invitation_code: str = Field(default="", max_length=128)


class SignupVerifyBody(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    code: str = Field(min_length=6, max_length=6)


class StepUpBody(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class AttemptBody(BaseModel):
    paper_id: str = Field(min_length=1, max_length=64)
    answers: dict[str, int]
    csrf_token: str = Field(min_length=32, max_length=128)


class InvitationBody(BaseModel):
    role: Literal["student", "faculty", "staff", "administrator", "chancellor"]
    full_name: str = Field(min_length=2, max_length=120)
    department: str = Field(min_length=2, max_length=100)


class AnnouncementBody(BaseModel):
    title: str = Field(min_length=4, max_length=120)
    body: str = Field(min_length=8, max_length=1200)
    category: Literal["CAMPUS", "COURSE", "WELLBEING", "ACADEMIC"]


class ServiceRequestBody(BaseModel):
    category: Literal["ACADEMIC", "FINANCIAL", "WELLBEING", "TECHNICAL", "CAMPUS"]
    subject: str = Field(min_length=4, max_length=120)
    description: str = Field(min_length=10, max_length=1200)


class ServiceRequestUpdateBody(BaseModel):
    status: Literal["open", "in_progress", "resolved"]


class AccountStatusBody(BaseModel):
    active: bool


def _check_csrf(request, token):
    expected = request.session.get("csrf", "")
    if not expected or not hmac.compare_digest(expected, token):
        raise HTTPException(status_code=403, detail="Your form session expired. Reload the portal and try again.")


def _require_session(request):
    sid = request.session.get("sid")
    if not sid:
        raise HTTPException(status_code=401, detail="Sign in to the campus portal first.")
    with _connect() as database:
        row = database.execute("SELECT * FROM edu_sessions WHERE sid_hash=?", (_sid_hash(sid),)).fetchone()
    if not row or row["revoked"] or time.time() - row["created_at"] > 3600:
        request.session.clear()
        raise HTTPException(status_code=401, detail="This portal session is no longer active. Sign in again.")
    return {"id": row["sid_hash"], **json.loads(row["state"])}


def _require_role(record, *roles):
    if record.get("role") not in roles:
        raise HTTPException(
            status_code=403,
            detail="Your campus role does not have permission to perform this action.",
        )


def _invitation_hash(token):
    return hmac.new(
        COOKIE_KEY.encode("utf-8"), token.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _account_summary(row):
    return {
        "username": row["username"],
        "full_name": row["full_name"],
        "role": row["role"],
        "department": row["department"],
        "created_at": row["created_at"],
        "is_active": bool(row["is_active"]),
    }


def _public_question_paper(row):
    questions = json.loads(row["questions"])
    return {
        "paper_id": row["paper_id"],
        "course_id": row["course_id"],
        "title": row["title"],
        "kind": row["kind"],
        "exam_date": row["exam_date"],
        "duration_minutes": int(row["duration"]),
        "questions": [
            {"id": question["id"], "prompt": question["prompt"], "options": question["options"]}
            for question in questions
        ],
    }


@app.get("/", response_class=HTMLResponse)
def portal_home():
    page = Path(__file__).with_name("education_portal.html").read_text(encoding="utf-8")
    return HTMLResponse(page, headers={"Cache-Control": "no-store"})


@app.get("/api/config")
def portal_config(request: Request):
    peer = request.client.host if request.client else ""
    try:
        import ipaddress
        if not ipaddress.ip_address(peer).is_loopback:
            raise HTTPException(status_code=404, detail="Not found.")
    except ValueError:
        raise HTTPException(status_code=404, detail="Not found.")
    return {
        "username": USERNAME,
        "password": PASSWORD,
        "totp_secret": TOTP_SECRET,
        "warning": "Local student demonstration credentials only. Campus records are illustrative sample data.",
    }


@app.get("/api/portal/status")
async def portal_status(request: Request):
    try:
        control = await asyncio.to_thread(_client().get_control)
        connected = True
        connection_error = None
    except Exception as error:
        control = None
        connected = False
        connection_error = str(error)
    authenticated = False
    student = None
    role = None
    csrf_token = ""
    if request.session.get("sid"):
        try:
            _require_session(request)
            authenticated = True
            student = request.session.get("username", USERNAME)
            role = request.session.get("role", "student")
            csrf_token = request.session.get("csrf", "")
        except HTTPException:
            pass
    return {
        "service": "online",
        "authenticated": authenticated,
        "student": student,
        "full_name": request.session.get("full_name"),
        "department": request.session.get("department"),
        "role": role,
        "csrf_token": csrf_token,
        "connected": connected,
        "connection_error": connection_error,
        "app_id": APP_ID or None,
        "console_url": CONSOLE_URL,
        "control_mode": control.get("control_mode") if control else None,
        "control_version": control.get("control_version") if control else None,
    }


@app.post("/api/auth/signup")
def portal_signup(body: SignupBody):
    username = body.username.strip()
    salt = secrets.token_bytes(16)
    totp_secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    role = "student"
    full_name = body.full_name.strip() or username.replace("-", " ").title()
    department = "School of Engineering"
    with _connect() as database:
        database.execute("BEGIN IMMEDIATE")
        existing = database.execute(
            "SELECT is_active FROM edu_students WHERE username=? COLLATE NOCASE",
            (username,),
        ).fetchone()
        if existing:
            raise HTTPException(
                status_code=409,
                detail="That username is already registered. Sign in or choose another username.",
            )
        if body.invitation_code:
            invitation = database.execute(
                """SELECT invitation_id,role,full_name,department,expires_at,accepted_at
                   FROM edu_invitations WHERE token_hash=?""",
                (_invitation_hash(body.invitation_code.strip()),),
            ).fetchone()
            if (
                not invitation
                or invitation["accepted_at"] is not None
                or invitation["expires_at"] <= time.time()
            ):
                raise HTTPException(
                    status_code=400,
                    detail="That campus invitation is invalid, expired, or already used.",
                )
            role = invitation["role"]
            full_name = invitation["full_name"]
            department = invitation["department"]
        database.execute(
            """INSERT INTO edu_students
               (username,password_salt,password_hash,totp_secret,totp_counter,
                is_active,created_at,role,full_name,department)
               VALUES(?,?,?,?,? ,0,?,?,?,?)""",
            (
                username, salt, _password_digest(body.password, salt),
                totp_secret, -1, time.time(), role, full_name, department,
            ),
        )
        if body.invitation_code:
            database.execute(
                "UPDATE edu_invitations SET accepted_at=? WHERE invitation_id=? AND accepted_at IS NULL",
                (time.time(), invitation["invitation_id"]),
            )
    label = f"{username}@Meridian"
    issuer = "Meridian Campus"
    otp_uri = (
        f"otpauth://totp/{label}?secret={totp_secret}&issuer={issuer}"
        "&algorithm=SHA1&digits=6&period=30"
    )
    return {
        "username": username,
        "role": role,
        "full_name": full_name,
        "totp_secret": totp_secret,
        "otpauth_uri": otp_uri,
        "message": "Add the authenticator key, then verify its current code to activate your account.",
    }


@app.post("/api/auth/signup/verify")
def portal_signup_verify(body: SignupVerifyBody):
    if not _valid_totp(body.username, body.code, allow_pending=True):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    return {"activated": True, "message": "Your account is ready. Sign in to continue."}


@app.post("/api/auth/login")
def portal_login(body: LoginBody, request: Request):
    with _connect() as database:
        student = database.execute(
            "SELECT * FROM edu_students WHERE username=? COLLATE NOCASE AND is_active=1",
            (body.username.strip(),),
        ).fetchone()
    password_valid = bool(
        student
        and hmac.compare_digest(
            bytes(student["password_hash"]),
            _password_digest(body.password, bytes(student["password_salt"])),
        )
    )
    if not password_valid or not student:
        raise HTTPException(status_code=401, detail="Student credentials are invalid.")
    username = student["username"]
    if not _valid_totp(username, body.code):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    record = {}
    gate.capture_request_after_auth(record, request)
    record.update(
        {
            "username": username,
            "role": student["role"],
            "full_name": student["full_name"] or username.replace("-", " ").title(),
            "department": student["department"],
        }
    )
    sid = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    with _connect() as database:
        database.execute(
            "INSERT INTO edu_sessions(sid_hash,state,created_at) VALUES(?,?,?)",
            (_sid_hash(sid), json.dumps(record, separators=(",", ":")), time.time()),
        )
    request.session.clear()
    request.session.update(
        {
            "sid": sid,
            "csrf": csrf,
            "username": username,
            "role": student["role"],
            "full_name": record["full_name"],
            "department": student["department"],
        }
    )
    return {
        "authenticated": True,
        "student": username,
        "role": student["role"],
        "full_name": record["full_name"],
        "department": student["department"],
        "csrf_token": csrf,
    }


@app.post("/api/auth/step-up")
def portal_step_up(body: StepUpBody, request: Request):
    record = _require_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if not _valid_totp(record["username"], body.code):
        raise HTTPException(status_code=401, detail="Authenticator code is invalid or already used.")
    gate.refresh_request_after_step_up(record, request)
    try:
        control = _client().get_control()
        if control["control_mode"] == "step_up":
            request.session["org_step_up_version"] = control["control_version"]
    except Exception:
        logger.exception("Could not confirm organization control while completing portal step-up.")
        raise HTTPException(status_code=503, detail="The ContextLatch connection could not be confirmed. Retry after reconnecting.")
    session_id = record.pop("id")
    with _connect() as database:
        database.execute(
            "UPDATE edu_sessions SET state=? WHERE sid_hash=? AND revoked=0",
            (json.dumps(record, separators=(",", ":")), session_id),
        )
    return {"verified": True, "csrf_token": request.session["csrf"]}


@app.post("/api/auth/logout")
def portal_logout(request: Request):
    record = _require_session(request)
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    with _connect() as database:
        database.execute("UPDATE edu_sessions SET revoked=1 WHERE sid_hash=?", (record["id"],))
    request.session.clear()
    return {"authenticated": False}


@app.get("/api/portal/dashboard")
def portal_dashboard(request: Request):
    record = _require_session(request)
    with _connect() as database:
        courses = database.execute("SELECT * FROM edu_courses ORDER BY course_id").fetchall()
        attempts = database.execute(
            """SELECT a.attempt_id,a.score,a.total,a.submitted_at,p.title,p.course_id
               FROM edu_attempts a JOIN edu_papers p ON p.paper_id=a.paper_id
               WHERE a.username=? ORDER BY a.submitted_at DESC LIMIT 10""",
            (record["username"],),
        ).fetchall()
        paper_count = database.execute("SELECT COUNT(*) FROM edu_papers").fetchone()[0]
        featured_papers = database.execute(
            """SELECT p.paper_id,p.title,p.kind,p.duration,c.name AS course_name
               FROM edu_papers p JOIN edu_courses c ON c.course_id=p.course_id
               ORDER BY p.exam_date DESC LIMIT 3"""
        ).fetchall()
        request_counts = {
            row["status"]: row["total"]
            for row in database.execute(
                "SELECT status,COUNT(*) AS total FROM edu_service_requests GROUP BY status"
            ).fetchall()
        }
        account_counts = {
            row["role"]: row["total"]
            for row in database.execute(
                "SELECT role,COUNT(*) AS total FROM edu_students WHERE is_active=1 GROUP BY role"
            ).fetchall()
        }
        announcements = database.execute(
            "SELECT announcement_id,title,body,category,published_at FROM edu_announcements ORDER BY published_at DESC LIMIT 4"
        ).fetchall()
        upcoming = database.execute(
            """SELECT s.event_id,s.title,s.event_type,s.starts_at,s.location,c.name AS course_name
               FROM edu_schedule s JOIN edu_courses c ON c.course_id=s.course_id
               WHERE s.starts_at>=? ORDER BY s.starts_at LIMIT 4""",
            (time.strftime("%Y-%m-%dT%H:%M"),),
        ).fetchall()
    response = {
        "student": {
            "name": record.get("full_name") or record["username"].replace("-", " ").title(),
            "program": "B.Tech · Computer Science",
            "semester": "Semester 5",
            "department": record.get("department", ""),
        },
        "role": record.get("role", "student"),
        "courses": [dict(course) for course in courses],
        "papers_available": paper_count,
        "featured_papers": [dict(paper) for paper in featured_papers],
        "attempts": [dict(attempt) for attempt in attempts],
        "average_mark": round(sum(course["mark"] for course in courses) / max(1, len(courses))),
        "announcements": [dict(item) for item in announcements],
        "upcoming": [dict(item) for item in upcoming],
        "contextlatch_protected": True,
    }
    if record.get("role") in {
        "faculty", "staff", "administrator", "chancellor"
    }:
        response["metrics"] = {
            "active_accounts": sum(account_counts.values()),
            "role_counts": account_counts,
            "open_requests": request_counts.get("open", 0),
            "in_progress_requests": request_counts.get("in_progress", 0),
            "resolved_requests": request_counts.get("resolved", 0),
            "course_count": len(courses),
        }
    return response


@app.get("/api/portal/admin/overview")
def portal_admin_overview(request: Request):
    record = _require_session(request)
    _require_role(record, "administrator", "chancellor")
    with _connect() as database:
        accounts = database.execute(
            """SELECT role,COUNT(*) AS total FROM edu_students
               WHERE is_active=1 GROUP BY role ORDER BY role"""
        ).fetchall()
        academic = database.execute(
            """SELECT name AS department,COUNT(*) AS courses,ROUND(AVG(mark)) AS average_mark
               FROM edu_courses GROUP BY name ORDER BY name"""
        ).fetchall()
        request_status = database.execute(
            """SELECT status,COUNT(*) AS total FROM edu_service_requests
               GROUP BY status ORDER BY status"""
        ).fetchall()
        recent_requests = database.execute(
            """SELECT r.request_id,r.username,s.full_name,r.category,r.subject,r.status,
                      r.assigned_to,r.created_at
               FROM edu_service_requests r JOIN edu_students s ON s.username=r.username
               ORDER BY r.updated_at DESC LIMIT 8"""
        ).fetchall()
    return {
        "accounts_by_role": [dict(row) for row in accounts],
        "academic_summary": [dict(row) for row in academic],
        "requests_by_status": [dict(row) for row in request_status],
        "recent_requests": [dict(row) for row in recent_requests],
    }


@app.get("/api/portal/admin/accounts")
def portal_admin_accounts(request: Request):
    record = _require_session(request)
    _require_role(record, "administrator")
    with _connect() as database:
        rows = database.execute(
            """SELECT username,full_name,role,department,created_at,is_active
               FROM edu_students ORDER BY role,full_name,username"""
        ).fetchall()
    return {"accounts": [_account_summary(row) for row in rows]}


@app.post("/api/portal/admin/accounts/{username}/status")
def portal_admin_account_status(
    username: str, body: AccountStatusBody, request: Request
):
    record = _require_session(request)
    _require_role(record, "administrator")
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if username.casefold() == record["username"].casefold():
        raise HTTPException(status_code=400, detail="You cannot deactivate your own administrator account.")
    with _connect() as database:
        account = database.execute(
            "SELECT username FROM edu_students WHERE username=? COLLATE NOCASE",
            (username,),
        ).fetchone()
        if not account:
            raise HTTPException(status_code=404, detail="Campus account not found.")
        database.execute(
            "UPDATE edu_students SET is_active=? WHERE username=?",
            (int(body.active), account["username"]),
        )
        if not body.active:
            sessions = database.execute(
                "SELECT sid_hash,state FROM edu_sessions WHERE revoked=0"
            ).fetchall()
            for session in sessions:
                try:
                    session_username = json.loads(session["state"]).get("username")
                except (TypeError, ValueError):
                    session_username = None
                if session_username == account["username"]:
                    database.execute(
                        "UPDATE edu_sessions SET revoked=1 WHERE sid_hash=?",
                        (session["sid_hash"],),
                    )
    return {"username": account["username"], "active": body.active}


@app.get("/api/portal/admin/invitations")
def portal_admin_invitations(request: Request):
    record = _require_session(request)
    _require_role(record, "administrator", "chancellor")
    with _connect() as database:
        rows = database.execute(
            """SELECT invitation_id,role,full_name,department,created_by,created_at,expires_at
               FROM edu_invitations WHERE accepted_at IS NULL AND expires_at>?
               ORDER BY created_at DESC""",
            (time.time(),),
        ).fetchall()
    return {"invitations": [dict(row) for row in rows]}


@app.post("/api/portal/admin/invitations")
def portal_create_invitation(body: InvitationBody, request: Request):
    record = _require_session(request)
    _require_role(record, "administrator", "chancellor")
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    if body.role == "administrator":
        raise HTTPException(
            status_code=403,
            detail="Additional administrator accounts must be provisioned through private service configuration.",
        )
    if body.role == "chancellor" and record["role"] != "administrator":
        raise HTTPException(
            status_code=403,
            detail="Only the bootstrap administrator can invite a chancellor.",
        )
    token = secrets.token_urlsafe(24)
    invitation_id = uuid.uuid4().hex[:12].upper()
    expires_at = time.time() + 72 * 60 * 60
    with _connect() as database:
        database.execute(
            """INSERT INTO edu_invitations
               (invitation_id,token_hash,role,full_name,department,created_by,created_at,expires_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (
                invitation_id,
                _invitation_hash(token),
                body.role,
                body.full_name.strip(),
                body.department.strip(),
                record["username"],
                time.time(),
                expires_at,
            ),
        )
    return {
        "invitation_id": invitation_id,
        "invitation_code": token,
        "role": body.role,
        "full_name": body.full_name.strip(),
        "expires_at": expires_at,
        "message": "Share this single-use code privately. It will not be shown again.",
    }


@app.get("/api/portal/requests")
def portal_service_requests(request: Request):
    record = _require_session(request)
    role = record.get("role", "student")
    with _connect() as database:
        if role == "student":
            rows = database.execute(
                """SELECT request_id,username,category,subject,description,status,
                          assigned_to,created_at,updated_at
                   FROM edu_service_requests WHERE username=?
                   ORDER BY updated_at DESC""",
                (record["username"],),
            ).fetchall()
        elif role in {"staff", "administrator", "chancellor"}:
            rows = database.execute(
                """SELECT r.request_id,r.username,s.full_name,r.category,r.subject,
                          r.description,r.status,r.assigned_to,r.created_at,r.updated_at
                   FROM edu_service_requests r JOIN edu_students s ON s.username=r.username
                   ORDER BY CASE r.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,
                            r.updated_at DESC"""
            ).fetchall()
        else:
            raise HTTPException(
                status_code=403,
                detail="Service request access is reserved for students and campus service staff.",
            )
    return {"requests": [dict(row) for row in rows]}


@app.post("/api/portal/requests")
def portal_create_service_request(body: ServiceRequestBody, request: Request):
    record = _require_session(request)
    _require_role(record, "student")
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    request_id = uuid.uuid4().hex[:12].upper()
    created_at = time.time()
    with _connect() as database:
        database.execute(
            """INSERT INTO edu_service_requests
               (request_id,username,category,subject,description,status,created_at,updated_at)
               VALUES(?,?,?,?,?,'open',?,?)""",
            (
                request_id,
                record["username"],
                body.category,
                body.subject.strip(),
                body.description.strip(),
                created_at,
                created_at,
            ),
        )
    return {"request_id": request_id, "status": "open"}


@app.patch("/api/portal/requests/{request_id}")
def portal_update_service_request(
    request_id: str, body: ServiceRequestUpdateBody, request: Request
):
    record = _require_session(request)
    _require_role(record, "staff", "administrator")
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    with _connect() as database:
        result = database.execute(
            """UPDATE edu_service_requests SET status=?,assigned_to=?,updated_at=?
               WHERE request_id=?""",
            (body.status, record["username"], time.time(), request_id),
        )
        if result.rowcount == 0:
            raise HTTPException(status_code=404, detail="Campus service request not found.")
    return {"request_id": request_id, "status": body.status}


@app.get("/api/portal/schedule")
def portal_schedule(request: Request):
    _require_session(request)
    with _connect() as database:
        rows = database.execute(
            """SELECT s.event_id,s.title,s.event_type,s.starts_at,s.location,c.name AS course_name
               FROM edu_schedule s JOIN edu_courses c ON c.course_id=s.course_id
               ORDER BY s.starts_at"""
        ).fetchall()
    return {"events": [dict(row) for row in rows]}


@app.get("/api/portal/resources")
def portal_resources(request: Request, course_id: str = ""):
    _require_session(request)
    with _connect() as database:
        if course_id:
            rows = database.execute(
                """SELECT r.resource_id,r.course_id,r.title,r.resource_type,r.description,c.name AS course_name
                   FROM edu_resources r JOIN edu_courses c ON c.course_id=r.course_id
                   WHERE r.course_id=? ORDER BY c.name,r.title""",
                (course_id,),
            ).fetchall()
        else:
            rows = database.execute(
                """SELECT r.resource_id,r.course_id,r.title,r.resource_type,r.description,c.name AS course_name
                   FROM edu_resources r JOIN edu_courses c ON c.course_id=r.course_id
                   ORDER BY c.name,r.title"""
            ).fetchall()
    return {"resources": [dict(row) for row in rows]}


@app.get("/api/portal/announcements")
def portal_announcements(request: Request):
    _require_session(request)
    with _connect() as database:
        rows = database.execute(
            "SELECT announcement_id,title,body,category,published_at FROM edu_announcements ORDER BY published_at DESC"
        ).fetchall()
    return {"announcements": [dict(row) for row in rows]}


@app.post("/api/portal/announcements")
def portal_create_announcement(body: AnnouncementBody, request: Request):
    record = _require_session(request)
    role = record.get("role", "student")
    if role not in {"faculty", "staff", "administrator", "chancellor"}:
        raise HTTPException(
            status_code=403,
            detail="Only authorized campus staff can publish campus updates.",
        )
    if role == "faculty" and body.category != "COURSE":
        raise HTTPException(
            status_code=403,
            detail="Faculty announcements must be limited to course updates.",
        )
    if role == "staff" and body.category not in {"CAMPUS", "WELLBEING"}:
        raise HTTPException(
            status_code=403,
            detail="Staff announcements must be campus or wellbeing updates.",
        )
    _check_csrf(request, request.headers.get("x-csrf-token", ""))
    announcement_id = uuid.uuid4().hex
    with _connect() as database:
        database.execute(
            """INSERT INTO edu_announcements
               (announcement_id,title,body,category,published_at)
               VALUES(?,?,?,?,?)""",
            (
                announcement_id,
                body.title.strip(),
                body.body.strip(),
                body.category,
                time.strftime("%Y-%m-%d"),
            ),
        )
    return {"announcement_id": announcement_id, "published": True}


@app.get("/api/portal/papers")
def portal_papers(request: Request, course_id: str = ""):
    record = _require_session(request)
    _require_role(record, "student")
    with _connect() as database:
        if course_id:
            rows = database.execute(
                "SELECT p.*,c.name AS course_name FROM edu_papers p JOIN edu_courses c ON c.course_id=p.course_id WHERE p.course_id=? ORDER BY p.exam_date DESC",
                (course_id,),
            ).fetchall()
        else:
            rows = database.execute(
                "SELECT p.*,c.name AS course_name FROM edu_papers p JOIN edu_courses c ON c.course_id=p.course_id ORDER BY p.exam_date DESC"
            ).fetchall()
    return {
        "papers": [
            {**_public_question_paper(row), "course_name": row["course_name"]}
            for row in rows
        ]
    }


@app.get("/api/portal/papers/{paper_id}")
def portal_get_paper(paper_id: str, request: Request):
    record = _require_session(request)
    _require_role(record, "student")
    with _connect() as database:
        row = database.execute("SELECT * FROM edu_papers WHERE paper_id=?", (paper_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Question paper not found.")
        database.execute(
            "INSERT INTO edu_paper_access(access_id,sid_hash,paper_id,opened_at) VALUES(?,?,?,?)",
            (uuid.uuid4().hex, record["id"], paper_id, time.time()),
        )
        return _public_question_paper(row)


@app.post("/api/portal/attempts")
def portal_submit_attempt(body: AttemptBody, request: Request):
    record = _require_session(request)
    _require_role(record, "student")
    _check_csrf(request, body.csrf_token)
    with _connect() as database:
        row = database.execute("SELECT * FROM edu_papers WHERE paper_id=?", (body.paper_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Question paper not found.")
        questions = json.loads(row["questions"])
        valid_question_ids = {question["id"] for question in questions}
        if set(body.answers) != valid_question_ids or any(
            isinstance(answer, bool) or not isinstance(answer, int) or answer < 0 or answer > 3
            for answer in body.answers.values()
        ):
            raise HTTPException(status_code=422, detail="Answer every question using one of its listed choices.")
        score = sum(body.answers[question["id"]] == question["answer"] for question in questions)
        attempt_id = uuid.uuid4().hex[:12].upper()
        submitted_at = time.time()
        database.execute(
            """INSERT INTO edu_attempts
               (attempt_id,sid_hash,paper_id,score,total,answers,submitted_at,username)
               VALUES(?,?,?,?,?,?,?,?)""",
            (
                attempt_id, record["id"], body.paper_id, score, len(questions),
                json.dumps(body.answers, separators=(",", ":"), sort_keys=True),
                submitted_at, record["username"],
            ),
        )
    return {
        "attempt_id": attempt_id,
        "score": score,
        "total": len(questions),
        "percentage": round(score / len(questions) * 100),
        "submitted_at": submitted_at,
        "message": "Your practice attempt was scored and saved to the portal database.",
    }


@app.get("/api/portal/attempts")
def portal_attempts(request: Request):
    record = _require_session(request)
    _require_role(record, "student")
    with _connect() as database:
        rows = database.execute(
            """SELECT a.attempt_id,a.score,a.total,a.submitted_at,p.title,p.course_id,c.name AS course_name
               FROM edu_attempts a JOIN edu_papers p ON p.paper_id=a.paper_id
               JOIN edu_courses c ON c.course_id=p.course_id
               WHERE a.username=? ORDER BY a.submitted_at DESC""",
            (record["username"],),
        ).fetchall()
    return {"attempts": [dict(row) for row in rows]}


@app.get("/api/health")
def health():
    with _connect() as database:
        database.execute("SELECT 1").fetchone()
    return {"status": "ok", "service": "education-portal"}


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, error: HTTPException):
    return JSONResponse(status_code=error.status_code, content={"detail": error.detail}, headers=error.headers)
