"""Secure Document Management System (SDMS) - CS3002 Information Security semester project."""
import os, io, re, time, uuid, secrets, hashlib, hmac, sqlite3
from functools import wraps
from flask import (Flask, g, request, session, redirect, url_for, render_template, abort, flash, send_file)
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from cryptography.exceptions import InvalidTag, InvalidSignature
import crypto_utils as cu
import audit
from db import get_db, init_db, close_db

BASE = os.path.dirname(os.path.abspath(__file__))
LEVEL = {"viewer": 1, "editor": 2, "owner": 3}
UNLOCKED = {}          # session-id -> unlocked RSA private key; lives only in server RAM, never on disk
DUMMY_HASH = generate_password_hash("dummy-password-for-timing")
MAX_FAILS, LOCK_SECONDS = 5, 300


class IntegrityError(Exception):
    pass


def make_user(db, username, password, role="user"):
    priv, pub = cu.generate_keypair()
    db.execute("INSERT INTO users(username,pw_hash,role,pub_key,enc_priv_key,created_at) VALUES(?,?,?,?,?,?)",
               (username, generate_password_hash(password), role, cu.pub_to_der(pub),
                cu.protect_private_key(priv, password), time.time()))
    db.commit()


def create_app(instance=None):
    app = Flask(__name__)
    inst = instance or os.environ.get("SDMS_INSTANCE") or os.path.join(BASE, "instance")
    os.makedirs(os.path.join(inst, "storage"), exist_ok=True)
    keyfile = os.path.join(inst, "secret.key")                 # server secrets live OUTSIDE the database
    if not os.path.exists(keyfile):
        with open(keyfile, "wb") as f:
            f.write(secrets.token_bytes(64))
        os.chmod(keyfile, 0o600)
    master = open(keyfile, "rb").read()
    app.config.update(
        SECRET_KEY=hashlib.sha256(b"session|" + master).digest(),
        AUDIT_KEY=hashlib.sha256(b"audit|" + master).digest(),
        DB_PATH=os.path.join(inst, "sdms.db"), STORAGE_DIR=os.path.join(inst, "storage"),
        ANCHOR_PATH=os.path.join(inst, "audit_anchor.txt"),
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SDMS_HTTPS") == "1",
        PERMANENT_SESSION_LIFETIME=1800)                       # 30 min idle timeout (refreshed per request)
    if not os.path.exists(app.config["DB_PATH"]):
        init_db(app.config["DB_PATH"])
    app.teardown_appcontext(close_db)
    app.jinja_env.globals["csrf_field"] = lambda: Markup(
        '<input type="hidden" name="csrf" value="%s">' % session.get("csrf", ""))
    app.jinja_env.filters["dt"] = lambda t: time.strftime("%Y-%m-%d %H:%M", time.gmtime(t)) if t else "never"

    # ------------------------------------------------------------------ hooks
    @app.before_request
    def _guard():
        session.setdefault("csrf", secrets.token_hex(16))
        session.permanent = True
        if request.method == "POST":                           # CSRF defence: synchroniser token
            sent = request.form.get("csrf", "")
            if not hmac.compare_digest(sent, session["csrf"]):
                audit.log("-", "csrf_rejected", request.path, "denied")
                abort(400, "CSRF token missing or invalid")

    @app.after_request
    def _headers(r):
        r.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'; form-action 'self'"
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["X-Frame-Options"] = "DENY"
        r.headers["Referrer-Policy"] = "no-referrer"
        r.headers["Cache-Control"] = "no-store"
        return r

    for code, msg in ((400, "Bad request"), (403, "Forbidden - insufficient permission"),
                      (404, "Not found"), (409, "Integrity check failed"), (413, "File too large (max 10 MB)")):
        app.register_error_handler(code, lambda e, c=code, m=msg: (render_template("error.html", code=c, msg=m), c))

    # ------------------------------------------------------------------ auth helpers
    def current_user():
        uid, sid = session.get("uid"), session.get("sid")
        if not uid or sid not in UNLOCKED:
            return None
        return get_db().execute("SELECT * FROM users WHERE id=? AND active=1", (uid,)).fetchone()

    def login_required(f):
        @wraps(f)
        def w(*a, **k):
            g.user = current_user()
            if not g.user:
                return redirect(url_for("login"))
            g.priv = UNLOCKED[session["sid"]]
            return f(*a, **k)
        return w

    def admin_required(f):
        @wraps(f)
        @login_required
        def w(*a, **k):
            if g.user["role"] != "admin":
                audit.log(g.user["username"], "privilege_denied", request.path, "denied", "admin only")
                abort(403)
            return f(*a, **k)
        return w

    def get_access(doc_id, need="viewer"):
        """Single choke-point: EVERY document operation calls this (server-side, per request)."""
        db = get_db()
        doc = db.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        acc = db.execute("SELECT * FROM doc_access WHERE doc_id=? AND user_id=? AND (expires_at IS NULL OR expires_at>?)",
                         (doc_id, g.user["id"], time.time())).fetchone() if doc else None
        if not doc or not acc:                                 # same answer for 'missing' and 'forbidden'
            audit.log(g.user["username"], "access_denied", doc_id[:64], "denied", "no permission or no such document")
            abort(404)
        if LEVEL[acc["role"]] < LEVEL[need]:
            audit.log(g.user["username"], "privilege_denied", doc["id"], "denied", f"needs {need}, has {acc['role']}")
            abort(403)
        return doc, acc

    # ------------------------------------------------------------------ crypto/storage helpers
    def blob_path(doc): return os.path.join(app.config["STORAGE_DIR"], doc["blob_name"])
    def aad(doc_id, version): return f"{doc_id}|{version}".encode()
    def sig_input(doc_id, pt_hash): return f"{doc_id}|{pt_hash}".encode()

    def read_document(doc, acc):
        """Decrypt + run all integrity checks. Raises IntegrityError on any failure."""
        try:
            blob = open(blob_path(doc), "rb").read()
        except FileNotFoundError:
            raise IntegrityError("ciphertext file missing")
        if cu.sha256_hex(blob) != doc["ct_sha256"]:
            raise IntegrityError("ciphertext hash mismatch (file changed outside the application)")
        dek = cu.unwrap_dek(g.priv, acc["wrapped_dek"])
        try:
            pt = cu.aes_decrypt(dek, blob, aad(doc["id"], doc["version"]))
        except InvalidTag:
            raise IntegrityError("AES-GCM authentication tag invalid (tampered, swapped or rolled back)")
        if cu.sha256_hex(pt) != doc["pt_sha256"]:
            raise IntegrityError("plaintext hash mismatch")
        signer = get_db().execute("SELECT pub_key FROM users WHERE id=?", (doc["signer_id"],)).fetchone()
        try:
            cu.verify(cu.load_pub(signer["pub_key"]), doc["signature"], sig_input(doc["id"], doc["pt_sha256"]))
        except InvalidSignature:
            raise IntegrityError("digital signature invalid")
        return pt, dek

    def title_of(doc, acc):
        try:
            return cu.aes_decrypt(cu.unwrap_dek(g.priv, acc["wrapped_dek"]), doc["title_enc"], doc["id"].encode()).decode()
        except Exception:
            return "[unreadable]"

    def write_blob(doc_id, version, dek, data):
        name = uuid.uuid4().hex + ".bin"
        ct = cu.aes_encrypt(dek, data, aad(doc_id, version))
        tmp = os.path.join(app.config["STORAGE_DIR"], name + ".tmp")
        with open(tmp, "wb") as f:
            f.write(ct)
        os.replace(tmp, os.path.join(app.config["STORAGE_DIR"], name))
        return name, cu.sha256_hex(ct)

    # ------------------------------------------------------------------ routes: identity
    @app.route("/")
    def index():
        return redirect(url_for("dashboard") if current_user() else url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            u, p = request.form.get("username", "").strip(), request.form.get("password", "")
            if not re.fullmatch(r"[A-Za-z0-9_]{3,32}", u):
                flash("Username: 3-32 letters, digits or underscore.")
            elif len(p) < 10:
                flash("Password must be at least 10 characters.")
            else:
                try:
                    make_user(get_db(), u, p)
                    audit.log(u, "register", u)
                    flash("Account created. Please log in.")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    flash("Username already taken.")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            db = get_db()
            name, pw = request.form.get("username", ""), request.form.get("password", "")
            u = db.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
            if u and u["locked_until"] > time.time():
                audit.log(name[:40], "login", "-", "denied", "account temporarily locked")
                flash("Invalid credentials or account locked.")
                return render_template("login.html")
            ok = check_password_hash(u["pw_hash"] if u else DUMMY_HASH, pw) and u and u["active"]
            if not ok:
                if u:
                    fails = u["failed"] + 1
                    db.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?",
                               (0 if fails >= MAX_FAILS else fails,
                                time.time() + LOCK_SECONDS if fails >= MAX_FAILS else 0, u["id"]))
                    db.commit()
                audit.log(name[:40], "login", "-", "failed", "bad credentials")
                flash("Invalid credentials or account locked.")
                return render_template("login.html")
            db.execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (u["id"],))
            db.commit()
            priv = cu.unlock_private_key(u["enc_priv_key"], pw)
            session.clear()                                    # new session id => no session fixation
            sid = secrets.token_hex(16)
            UNLOCKED[sid] = priv
            session.update(uid=u["id"], sid=sid, csrf=secrets.token_hex(16))
            audit.log(u["username"], "login", "-")
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        audit.log(g.user["username"], "logout")
        UNLOCKED.pop(session.get("sid"), None)
        session.clear()
        return redirect(url_for("login"))

    @app.route("/password", methods=["POST"])
    @login_required
    def change_password():
        old, new = request.form.get("old", ""), request.form.get("new", "")
        if not check_password_hash(g.user["pw_hash"], old) or len(new) < 10:
            flash("Wrong current password or new password shorter than 10 characters.")
        else:
            db = get_db()                                      # re-wrap private key; documents need no re-encryption
            db.execute("UPDATE users SET pw_hash=?, enc_priv_key=? WHERE id=?",
                       (generate_password_hash(new), cu.protect_private_key(g.priv, new), g.user["id"]))
            db.commit()
            audit.log(g.user["username"], "password_change")
            flash("Password changed.")
        return redirect(url_for("dashboard"))

    # ------------------------------------------------------------------ routes: documents
    @app.route("/dashboard")
    @login_required
    def dashboard():
        rows = get_db().execute(
            "SELECT d.*, a.role AS my_role, a.wrapped_dek, a.expires_at AS exp, u.username AS owner FROM doc_access a "
            "JOIN documents d ON d.id=a.doc_id JOIN users u ON u.id=d.owner_id "
            "WHERE a.user_id=? AND (a.expires_at IS NULL OR a.expires_at>?) ORDER BY d.updated_at DESC",
            (g.user["id"], time.time())).fetchall()
        docs = [dict(r, title=title_of(r, {"wrapped_dek": r["wrapped_dek"]})) for r in rows]
        return render_template("dashboard.html", docs=docs)

    @app.route("/upload", methods=["POST"])
    @login_required
    def upload():
        f = request.files.get("file")
        data = f.read() if f else b""
        if not f or not f.filename or not data:
            flash("Choose a non-empty file.")
            return redirect(url_for("dashboard"))
        db, doc_id, ver, now = get_db(), str(uuid.uuid4()), 1, time.time()
        dek = cu.new_dek()                                     # protection happens on the server BEFORE anything is stored
        name, ct_hash = write_blob(doc_id, ver, dek, data)
        pt_hash = cu.sha256_hex(data)
        db.execute("INSERT INTO documents VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                   (doc_id, g.user["id"], cu.aes_encrypt(dek, (secure_filename(f.filename) or "document").encode(), doc_id.encode()),
                    name, len(data), ver, ct_hash, pt_hash, cu.sign(g.priv, sig_input(doc_id, pt_hash)),
                    g.user["id"], now, now))
        db.execute("INSERT INTO doc_access VALUES(?,?,?,?,?,?,?)",
                   (doc_id, g.user["id"], "owner", cu.wrap_dek(cu.load_pub(g.user["pub_key"]), dek), None, g.user["id"], now))
        db.commit()
        audit.log(g.user["username"], "upload", doc_id, detail=f"{len(data)} bytes")
        return redirect(url_for("doc_view", doc_id=doc_id))

    @app.route("/doc/<doc_id>")
    @login_required
    def doc_view(doc_id):
        doc, acc = get_access(doc_id)
        db = get_db()
        shares = history = []
        if acc["role"] == "owner":
            shares = db.execute("SELECT a.*, u.username FROM doc_access a JOIN users u ON u.id=a.user_id "
                                "WHERE a.doc_id=? AND a.role!='owner'", (doc_id,)).fetchall()
            history = db.execute("SELECT ts,actor,action,outcome FROM audit_log WHERE target=? ORDER BY seq DESC LIMIT 15",
                                 (doc_id,)).fetchall()
        signer = db.execute("SELECT username FROM users WHERE id=?", (doc["signer_id"],)).fetchone()["username"]
        return render_template("doc.html", doc=doc, acc=acc, title=title_of(doc, acc), shares=shares,
                               history=history, signer=signer)

    @app.route("/doc/<doc_id>/download")
    @login_required
    def download(doc_id):
        doc, acc = get_access(doc_id, "viewer")
        try:
            pt, _ = read_document(doc, acc)
        except IntegrityError as e:
            audit.log(g.user["username"], "download", doc_id, "integrity_failure", str(e))
            abort(409)
        audit.log(g.user["username"], "download", doc_id)
        # served from RAM (no temp file); forced download; never rendered inline by the browser
        return send_file(io.BytesIO(pt), as_attachment=True, download_name=title_of(doc, acc),
                         mimetype="application/octet-stream")

    @app.route("/doc/<doc_id>/verify", methods=["POST"])
    @login_required
    def verify_doc(doc_id):
        doc, acc = get_access(doc_id, "viewer")
        try:
            read_document(doc, acc)
            audit.log(g.user["username"], "verify", doc_id)
            flash("Integrity OK: ciphertext hash, AES-GCM tag, plaintext hash and signature all verified.")
        except IntegrityError as e:
            audit.log(g.user["username"], "verify", doc_id, "integrity_failure", str(e))
            flash("INTEGRITY FAILURE: " + str(e))
        return redirect(url_for("doc_view", doc_id=doc_id))

    @app.route("/doc/<doc_id>/update", methods=["POST"])
    @login_required
    def update(doc_id):
        doc, acc = get_access(doc_id, "editor")
        f = request.files.get("file")
        data = f.read() if f else b""
        if not data:
            flash("Choose a non-empty file.")
            return redirect(url_for("doc_view", doc_id=doc_id))
        dek, ver, db = cu.unwrap_dek(g.priv, acc["wrapped_dek"]), doc["version"] + 1, get_db()
        name, ct_hash = write_blob(doc_id, ver, dek, data)
        pt_hash = cu.sha256_hex(data)
        old = blob_path(doc)
        db.execute("UPDATE documents SET blob_name=?,size=?,version=?,ct_sha256=?,pt_sha256=?,signature=?,signer_id=?,updated_at=? WHERE id=?",
                   (name, len(data), ver, ct_hash, pt_hash, cu.sign(g.priv, sig_input(doc_id, pt_hash)),
                    g.user["id"], time.time(), doc_id))
        db.commit()
        if os.path.exists(old):
            os.remove(old)
        audit.log(g.user["username"], "update", doc_id, detail=f"v{ver}")
        flash(f"New version {ver} stored.")
        return redirect(url_for("doc_view", doc_id=doc_id))

    @app.route("/doc/<doc_id>/delete", methods=["POST"])
    @login_required
    def delete(doc_id):
        doc, _ = get_access(doc_id, "owner")
        db = get_db()
        db.execute("DELETE FROM doc_access WHERE doc_id=?", (doc_id,))   # destroys every wrapped key (crypto-erase)
        db.execute("DELETE FROM documents WHERE id=?", (doc_id,))
        db.commit()
        if os.path.exists(blob_path(doc)):
            os.remove(blob_path(doc))
        audit.log(g.user["username"], "delete", doc_id)
        flash("Document deleted.")
        return redirect(url_for("dashboard"))

    # ------------------------------------------------------------------ routes: sharing
    @app.route("/doc/<doc_id>/share", methods=["POST"])
    @login_required
    def share(doc_id):
        doc, acc = get_access(doc_id, "owner")
        db = get_db()
        target = db.execute("SELECT * FROM users WHERE username=? AND active=1", (request.form.get("username", ""),)).fetchone()
        role = request.form.get("role")
        try:
            hours = int(request.form.get("hours") or 0)
        except ValueError:
            hours = -1
        if not target or target["id"] == g.user["id"] or role not in ("viewer", "editor") or not 0 <= hours <= 720:
            flash("Invalid share request.")
            return redirect(url_for("doc_view", doc_id=doc_id))
        dek = cu.unwrap_dek(g.priv, acc["wrapped_dek"])
        exp = time.time() + hours * 3600 if hours else None
        db.execute("INSERT OR REPLACE INTO doc_access VALUES(?,?,?,?,?,?,?)",
                   (doc_id, target["id"], role, cu.wrap_dek(cu.load_pub(target["pub_key"]), dek), exp, g.user["id"], time.time()))
        db.commit()
        audit.log(g.user["username"], "share", doc_id, detail=f"to={target['username']} role={role} hours={hours}")
        flash(f"Shared with {target['username']} as {role}.")
        return redirect(url_for("doc_view", doc_id=doc_id))

    @app.route("/doc/<doc_id>/revoke", methods=["POST"])
    @login_required
    def revoke(doc_id):
        doc, acc = get_access(doc_id, "owner")
        db = get_db()
        try:
            uid = int(request.form.get("user_id", ""))
        except ValueError:
            abort(400)
        row = db.execute("SELECT u.username FROM doc_access a JOIN users u ON u.id=a.user_id "
                         "WHERE a.doc_id=? AND a.user_id=? AND a.role!='owner'", (doc_id, uid)).fetchone()
        if not row:
            flash("No such share.")
            return redirect(url_for("doc_view", doc_id=doc_id))
        pt, _ = read_document(doc, acc)                        # verify before re-encrypting
        db.execute("DELETE FROM doc_access WHERE doc_id=? AND user_id=?", (doc_id, uid))
        # Key rotation: new DEK, re-encrypt, re-wrap for the remaining users => revoked user's old key is useless
        new, ver = cu.new_dek(), doc["version"] + 1
        name, ct_hash = write_blob(doc_id, ver, new, pt)
        for a in db.execute("SELECT a.user_id, u.pub_key FROM doc_access a JOIN users u ON u.id=a.user_id WHERE a.doc_id=?", (doc_id,)).fetchall():
            db.execute("UPDATE doc_access SET wrapped_dek=? WHERE doc_id=? AND user_id=?",
                       (cu.wrap_dek(cu.load_pub(a["pub_key"]), new), doc_id, a["user_id"]))
        db.execute("UPDATE documents SET blob_name=?,version=?,ct_sha256=?,title_enc=? WHERE id=?",
                   (name, ver, ct_hash, cu.aes_encrypt(new, title_of(doc, acc).encode(), doc_id.encode()), doc_id))
        db.commit()
        if os.path.exists(blob_path(doc)):
            os.remove(blob_path(doc))
        audit.log(g.user["username"], "revoke", doc_id, detail=f"from={row['username']} key_rotated_v{ver}")
        flash(f"Access revoked for {row['username']}; document key rotated.")
        return redirect(url_for("doc_view", doc_id=doc_id))

    # ------------------------------------------------------------------ routes: administration (metadata only)
    @app.route("/admin")
    @admin_required
    def admin():
        db = get_db()
        users = db.execute("SELECT id,username,role,active,failed,created_at FROM users ORDER BY id").fetchall()
        docs = db.execute("SELECT d.id,d.size,d.version,d.created_at,u.username AS owner FROM documents d "
                          "JOIN users u ON u.id=d.owner_id ORDER BY d.created_at DESC").fetchall()
        return render_template("admin.html", users=users, docs=docs)

    @app.route("/admin/user/<int:uid>/toggle", methods=["POST"])
    @admin_required
    def toggle_user(uid):
        db = get_db()
        u = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u or uid == g.user["id"]:
            abort(400)
        db.execute("UPDATE users SET active=? WHERE id=?", (0 if u["active"] else 1, uid))
        db.commit()
        audit.log(g.user["username"], "user_disable" if u["active"] else "user_enable", u["username"])
        return redirect(url_for("admin"))

    @app.route("/admin/integrity", methods=["POST"])
    @admin_required
    def admin_integrity():
        bad = []
        for d in get_db().execute("SELECT * FROM documents"):
            try:
                ok = cu.sha256_hex(open(blob_path(d), "rb").read()) == d["ct_sha256"]
            except FileNotFoundError:
                ok = False
            if not ok:
                bad.append(d["id"])
        audit.log(g.user["username"], "integrity_scan", "-", "ok" if not bad else "integrity_failure", f"bad={len(bad)}")
        flash("All stored ciphertexts match their hashes." if not bad else "TAMPERED/MISSING: " + ", ".join(bad))
        return redirect(url_for("admin"))

    @app.route("/admin/audit")
    @admin_required
    def audit_view():
        db = get_db()
        status = audit.verify_chain(db, app.config["AUDIT_KEY"], app.config["ANCHOR_PATH"])
        rows = db.execute("SELECT * FROM audit_log ORDER BY seq DESC LIMIT 200").fetchall()
        susp = db.execute("SELECT actor, COUNT(*) AS n FROM audit_log WHERE outcome!='ok' GROUP BY actor HAVING n>=3 ORDER BY n DESC").fetchall()
        return render_template("audit.html", rows=rows, status=status, susp=susp)

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=False)
