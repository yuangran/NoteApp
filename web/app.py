"""NotesApp - a small grades application.

Deliberately insecure teaching app for the EPITA Computer Security course.
Do not deploy this anywhere real.
"""
import os
import csv
import io
import json
import hmac
import time
import base64
import hashlib
import re
import secrets
import subprocess

import psycopg2
import psycopg2.extras
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from comment_crypto import PREFIX, decrypt_comment, encrypt_comment
from export_integrity import sign_export
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, Response, jsonify, abort,
)

# --- Configuration ------------------------------------------------------------
# All configuration comes from the environment. docker-compose.yml only names the
# secrets; their values live in .env, which Git never sees.
# Flaw #12 fix (secret in Git history): no default value for any of the three
# secrets. The old values are still readable in git history, so they were
# rotated, not deleted - and if a variable is missing the app now refuses to
# start (KeyError) instead of quietly falling back to a value anyone can read.
DB_HOST = os.environ.get("DB_HOST", "db")
DB_NAME = os.environ.get("DB_NAME", "notesapp")
DB_USER = os.environ.get("DB_USER", "notesapp")
DB_PASSWORD = os.environ["POSTGRES_PASSWORD"]
JWT_SECRET = os.environ["JWT_SECRET"]
SECRET_KEY = os.environ["SECRET_KEY"]

app = Flask(__name__)
app.secret_key = SECRET_KEY
# Flaw #11 fix (CSRF) - defence in depth: keep the session cookie off most
# cross-site POSTs, so the browser itself tends to drop a forged request.
# This is the browser's seatbelt; the server must not rely on it alone.
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


# --- CSRF protection (flaw #11 fix) -------------------------------------------
# A valid session cookie proves WHO the browser belongs to, not whether the user
# meant to send this request. Every state-changing POST must also carry a secret
# that only NotesApp's own pages print: a per-session token. Another site can
# make the browser send a request, but the same-origin policy stops it from
# reading our HTML, so it can never learn the token.
def csrf_token():
    """One random secret per session. Our own forms print it; other sites cannot read it."""
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    """Every state-changing POST must carry the session's token (login is exempt)."""
    if request.method == "POST" and request.endpoint != "login":
        expected = session.get("csrf")
        sent = request.form.get("csrf_token", "")
        # Fail closed: no token in the session means refuse. Without `not expected
        # or`, a session that has no token yet would compare "" with "" - equal -
        # and the forged request would pass.
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, "CSRF token missing or wrong")


ph = PasswordHasher()


def is_argon2_hash(value: str) -> bool:
    return value.startswith("$argon2")


LOG_FILE = os.environ.get("NOTESAPP_LOG", "/var/log/notesapp/app.log")


def log(msg):
    """Very small access log. No rotation, no policy (see flaw #14)."""
    try:
        with open(LOG_FILE, "a") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except OSError:
        pass


# --- Database -----------------------------------------------------------------
def get_db():
    conn = psycopg2.connect(
        host=DB_HOST, dbname=DB_NAME, user=DB_USER, password=DB_PASSWORD,
        cursor_factory=psycopg2.extras.RealDictCursor,
    )
    conn.autocommit = True
    return conn


def encrypt_existing_comments():
    """Convert the starter database's plaintext comments on first startup."""
    conn = get_db()
    conn.autocommit = False
    try:
        cur = conn.cursor()
        cur.execute("SELECT id, comment FROM notes WHERE comment IS NOT NULL FOR UPDATE")
        notes = cur.fetchall()
        encrypted = any(note["comment"].startswith(PREFIX) for note in notes)
        if encrypted and any(not note["comment"].startswith(PREFIX) for note in notes):
            raise ValueError("Mixed plaintext and encrypted comments")
        for note in notes:
            comment = note["comment"]
            if encrypted:
                decrypt_comment(comment)  # Fail startup if the key is wrong.
            else:
                cur.execute(
                    "UPDATE notes SET comment = %s WHERE id = %s",
                    (encrypt_comment(comment), note["id"]),
                )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# --- Minimal JWT (deliberately weak) ------------------------------------------
def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(s: str) -> bytes:
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def make_jwt(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(payload).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(sig)}"


def verify_jwt(token: str):
    """Decode and verify a JWT. Only HS256 with a valid signature is accepted.

    The server pins the algorithm; the token header cannot choose it.
    """
    try:
        h_b64, p_b64, sig_b64 = token.split(".")
    except ValueError:
        return None
    try:
        header = json.loads(_b64url_decode(h_b64))
        payload = json.loads(_b64url_decode(p_b64))
    except Exception:
        return None

    # The SERVER decides the algorithm. The token's header does not get to choose.
    # Anything that is not exactly HS256 (including "none") is rejected.
    if header.get("alg") != "HS256":
        return None
    signing_input = f"{h_b64}.{p_b64}".encode()
    expected = _b64url(hmac.new(JWT_SECRET.encode(), signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(expected, sig_b64):
        return None
    return payload


def current_identity():
    """Return the acting identity from a Bearer JWT if present, else the session."""
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        payload = verify_jwt(auth[7:].strip())
        if payload:
            return payload
    if "user_id" in session:
        return {"user_id": session["user_id"], "username": session.get("username"),
                "role": session.get("role")}
    return None


# --- Auth helpers -------------------------------------------------------------
def login_required(role=None):
    if "user_id" not in session:
        return False
    if role and session.get("role") != role:
        return False
    return True


# --- Routes -------------------------------------------------------------------
@app.route("/")
def index():
    if "user_id" in session:
        role = session.get("role")
        if role == "student":
            return redirect(url_for("dashboard"))
        if role == "teacher":
            return redirect(url_for("teacher"))
        if role == "admin":
            return redirect(url_for("admin"))
    return redirect(url_for("login"))


# --- Login attempt counter (flaw #5 fix: no rate limiting) --------------------
# A wrong password costs Eve nothing, so she can send thousands. The server must
# COUNT the wrong tries and, after a few of them, refuse to even check for one
# minute (429 Too Many Requests). Argon2 (class 5) only slows an OFFLINE attacker
# who stole the hashes; against the live /login door, only the server can slow
# her down. The counters live in memory (one process, one worker), so a restart
# forgets them - enough to make guessing slow and visible, not to stop it.
MAX_TRIES = 5        # wrong tries allowed for one account...
MAX_TRIES_IP = 20    # ...and for one address (many people can share one address)
WINDOW = 60          # ...in this many seconds


_tries = {}          # key -> timestamps of the recent wrong tries


def recent_tries(key):
    """Wrong tries for this key in the last WINDOW seconds (older ones are forgotten)."""
    now = time.time()
    _tries[key] = [t for t in _tries.get(key, []) if now - t < WINDOW]
    return _tries[key]


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # Flaw #5 fix: look at the counter BEFORE checking the password. Five
        # wrong tries for this account in the last minute? The server does not
        # even read the password - it answers 429 and returns right away.
        user_key = "user:" + username
        ip_key = "ip:" + request.remote_addr
        # The per-account counter alone does not see Eve walking from door to
        # door (password spraying): each account gets only one wrong try. A
        # second counter, per address, catches that. Its limit is higher (20 vs
        # 5) because a whole class can sit behind a single address.
        if (len(recent_tries(user_key)) >= MAX_TRIES
                or len(recent_tries(ip_key)) >= MAX_TRIES_IP):
            log(f"login blocked username={username!r}")
            error = "Too many attempts. Wait one minute."
            return render_template("login.html", error=error), 429
        # Flaw #8 fix (SQL injection): parameterised query. The %s is a
        # placeholder the driver fills with `username` as *data*, never as SQL
        # grammar - so quotes, --, or UNION in the input are just characters.
        query = "SELECT id, username, role, password FROM users WHERE username = %s"
        conn = get_db()
        cur = conn.cursor()
        try:
            cur.execute(query, (username,))
            row = cur.fetchone()
        except Exception as e:
            # Keep the raw error visible - helps the SQLi session.
            error = f"Query error: {e}"
            row = None
        authenticated = False
        if row:
            stored = row["password"]
            if is_argon2_hash(stored):
                try:
                    ph.verify(stored, password)
                    authenticated = True
                except (VerificationError, InvalidHashError):
                    authenticated = False
            elif stored == password:
                new_hash = ph.hash(password)
                cur.execute(
                    "UPDATE users SET password = %s WHERE id = %s",
                    (new_hash, row["id"]),
                )
                authenticated = True
                log(f"upgraded {row['username']} to argon2")
        conn.close()
        if authenticated:
            session["user_id"] = row["id"]
            session["username"] = row["username"]
            session["role"] = row["role"]
            # Issue a weak JWT the dashboard uses to call the API.
            session["token"] = make_jwt({
                "user_id": row["id"], "username": row["username"], "role": row["role"],
            })
            log(f"login success user={row['username']} role={row['role']}")
            return redirect(url_for("index"))
        if not error:
            error = "Invalid credentials."
        # Flaw #5 fix: count this wrong try on both keys so either counter can trip.
        recent_tries(user_key).append(time.time())
        recent_tries(ip_key).append(time.time())
        log(f"login failure username={username!r}")
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    if not login_required():
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT n.id, n.grade, n.comment, c.name AS class_name "
        "FROM notes n JOIN classes c ON c.id = n.class_id "
        "WHERE n.student_id = %s ORDER BY c.name",
        (session["user_id"],),
    )
    notes = cur.fetchall()
    conn.close()
    for note in notes:
        note["comment"] = decrypt_comment(note["comment"])
    return render_template("dashboard.html", notes=notes, token=session.get("token"))


@app.route("/api/notes/<int:note_id>")
def api_notes(note_id):
    ident = current_identity()
    if not ident:
        return jsonify({"error": "unauthorized"}), 401
    conn = get_db()
    cur = conn.cursor()
    # Flaw #7 (IDOR): the owner of the note is never checked. Any authenticated
    # caller can read any note id. Flaw #4: `ident` may come from a forged token.
    cur.execute(
        "SELECT n.id, n.student_id, n.class_id, n.grade, n.comment, "
        "u.username AS student, c.name AS class_name "
        "FROM notes n JOIN users u ON u.id = n.student_id "
        "JOIN classes c ON c.id = n.class_id WHERE n.id = %s",
        (note_id,),
    )
    note = cur.fetchone()
    conn.close()
    if not note:
        return jsonify({"error": "not found"}), 404
    # Flaw #7 fix (IDOR / broken access control): authentication is not enough;
    # we must also check authorization. A student may read only their OWN note.
    # Teachers and admins are allowed to read any note (that is their job).
    # We return 404 (not 403) so we do not even confirm the id exists.
    if (note["student_id"] != ident["user_id"]
            and ident.get("role") not in ("teacher", "admin")):
        return jsonify({"error": "not found"}), 404
    note["comment"] = decrypt_comment(note["comment"])
    note["grade"] = float(note["grade"]) if note["grade"] is not None else None
    return jsonify(note)


@app.route("/teacher")
def teacher():
    if not login_required("teacher"):
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    # A teacher sees every class (no owner scoping - broken access control).
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY name")
    classes = cur.fetchall()
    cur.execute(
        "SELECT n.id, n.grade, n.comment, n.student_id, n.class_id, "
        "u.username AS student, c.name AS class_name "
        "FROM notes n JOIN users u ON u.id = n.student_id "
        "JOIN classes c ON c.id = n.class_id ORDER BY c.name, u.username"
    )
    notes = cur.fetchall()
    cur.execute("SELECT id, username FROM users WHERE role = 'student' ORDER BY username")
    students = cur.fetchall()
    conn.close()
    for note in notes:
        note["comment"] = decrypt_comment(note["comment"])
    return render_template("teacher.html", classes=classes, notes=notes, students=students)


@app.route("/grades", methods=["POST"])
def grades():
    # Flaw #11 fix (CSRF): the global check_csrf before_request hook now rejects
    # any POST here that does not carry this session's csrf_token, so a forged
    # cross-site request on the cookie alone is refused with 400.
    if not login_required("teacher"):
        return redirect(url_for("login"))
    note_id = request.form.get("note_id", "").strip()
    student_id = request.form.get("student_id")
    class_id = request.form.get("class_id")
    grade = request.form.get("grade")
    comment = encrypt_comment(request.form.get("comment", ""))
    conn = get_db()
    cur = conn.cursor()
    if note_id:
        cur.execute(
            "UPDATE notes SET grade = %s, comment = %s WHERE id = %s",
            (grade, comment, note_id),
        )
    else:
        cur.execute(
            "INSERT INTO notes (student_id, class_id, grade, comment) "
            "VALUES (%s, %s, %s, %s)",
            (student_id, class_id, grade, comment),
        )
    conn.close()
    log(f"grade write by {session.get('username')} note_id={note_id or 'new'}")
    return redirect(url_for("teacher"))


@app.route("/export.csv")
def export_csv():
    if not login_required("teacher"):
        return redirect(url_for("login"))
    class_id = request.args.get("class_id")
    conn = get_db()
    cur = conn.cursor()
    if class_id:
        cur.execute(
            "SELECT u.username AS student, c.name AS class, n.grade, n.comment "
            "FROM notes n JOIN users u ON u.id = n.student_id "
            "JOIN classes c ON c.id = n.class_id WHERE n.class_id = %s "
            "ORDER BY u.username",
            (class_id,),
        )
    else:
        cur.execute(
            "SELECT u.username AS student, c.name AS class, n.grade, n.comment "
            "FROM notes n JOIN users u ON u.id = n.student_id "
            "JOIN classes c ON c.id = n.class_id ORDER BY c.name, u.username"
        )
    rows = cur.fetchall()
    conn.close()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["student", "class", "grade", "comment"])
    for r in rows:
        writer.writerow([r["student"], r["class"], r["grade"], decrypt_comment(r["comment"])])
    return Response(
        sign_export(buf.getvalue().encode("utf-8")), mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=grades.csv"},
    )


@app.route("/admin")
def admin():
    if not login_required("admin"):
        return redirect(url_for("login"))
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, teacher_id FROM users ORDER BY id")
    users = cur.fetchall()
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY id")
    classes = cur.fetchall()
    conn.close()
    return render_template("admin.html", users=users, classes=classes,
                           ping_result=request.args.get("ping_result"))


@app.route("/admin/ping", methods=["POST"])
def admin_ping():
    # Flaw #11 fix (CSRF): guarded by the global check_csrf before_request hook.
    # (Flaw #9, command injection, is fixed below - see the note before subprocess.)
    if not login_required("admin"):
        return redirect(url_for("login"))
    host = request.form.get("host", "")
    # Flaw #9 fix (command injection): no shell. Pass the command as an argument
    # list, so `host` is a single argument from start to finish - the shell
    # metacharacters ;, |, && never reach a shell, because there is no shell.
    # Defence in depth: also reject anything that is not a plain hostname/IP.
    if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        output = "Invalid host."
    else:
        try:
            result = subprocess.run(
                ["ping", "-c", "1", host],
                capture_output=True, text=True, timeout=10,
            )
            output = result.stdout + result.stderr
        except Exception as e:
            output = str(e)
    log(f"admin ping host={host!r}")
    return render_template("admin.html", users=_all_users(), classes=_all_classes(),
                           ping_result=output)


def _all_users():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, username, role, teacher_id FROM users ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return rows


def _all_classes():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, name, teacher_id FROM classes ORDER BY id")
    rows = cur.fetchall()
    conn.close()
    return rows


@app.route("/admin/users", methods=["POST"])
def admin_users():
    if not login_required("admin"):
        return redirect(url_for("login"))
    action = request.form.get("action")
    conn = get_db()
    cur = conn.cursor()
    if action == "create":
        cur.execute(
            "INSERT INTO users (username, password, role, teacher_id) "
            "VALUES (%s, %s, %s, %s)",
            (request.form.get("username"), request.form.get("password"),
             request.form.get("role", "student"), None),
        )
    elif action == "delete":
        cur.execute("DELETE FROM users WHERE id = %s", (request.form.get("user_id"),))
    conn.close()
    return redirect(url_for("admin"))


@app.route("/healthz")
def healthz():
    try:
        conn = get_db()
        conn.close()
        return "ok", 200
    except Exception as e:
        return f"db error: {e}", 500


if __name__ == "__main__":
    encrypt_existing_comments()
    # Plain HTTP on purpose (flaw #3). Nginx + TLS is added in a later lab.
    app.run(host="0.0.0.0", port=5000, debug=True)
