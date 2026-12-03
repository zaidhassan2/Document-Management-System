"""Controlled security tests against OUR OWN application using temporary test accounts/data.
Run:  python tests/run_security_tests.py      (writes tests/evidence.txt)"""
import os, sys, io, re, time, sqlite3, tempfile, glob, shutil
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app import create_app, make_user
from db import get_db
import crypto_utils as cu
from cryptography.exceptions import InvalidTag

OUT, RESULTS = [], []
def say(s=""): print(s); OUT.append(s)
def check(name, cond, detail=""):
    RESULTS.append(cond); say(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  -> {detail}" if detail else ""))
def hdr(t): say(); say("=" * 78); say(t); say("=" * 78)

inst = tempfile.mkdtemp(prefix="sdms_test_")
app = create_app(inst)
with app.app_context():
    for n, r in [("admin", "admin"), ("alice", "user"), ("bob", "user"), ("mallory", "user")]:
        make_user(get_db(), n, f"{n.capitalize()}Test#2026", r)
DB = app.config["DB_PATH"]; STORE = app.config["STORAGE_DIR"]

def client(user=None):
    c = app.test_client(); c.get("/login")
    if user:
        r = c.post("/login", data={"username": user, "password": f"{user.capitalize()}Test#2026", "csrf": tok(c)})
        assert r.status_code == 302, "login failed for " + user
    return c
def tok(c):
    with c.session_transaction() as s: return s["csrf"]
def post(c, url, **data):
    files = {k: (io.BytesIO(v[1]), v[0]) for k, v in data.items() if isinstance(v, tuple)}
    form = {k: v for k, v in data.items() if not isinstance(v, tuple)}
    return c.post(url, data={**form, **files, "csrf": tok(c)}, content_type="multipart/form-data")
def upload(c, name, body):
    r = post(c, "/upload", file=(name, body)); return r.headers["Location"].split("/doc/")[1]
def rows(sql, *a):
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row
    try: return c.execute(sql, a).fetchall()
    finally: c.close()
def sql(q, *a, path=None):
    c = sqlite3.connect(path or DB)
    try:
        c.execute(q, a); c.commit()
    finally:
        c.close()
def blob_of(doc_id): return os.path.join(STORE, rows("SELECT blob_name FROM documents WHERE id=?", doc_id)[0]["blob_name"])

SECRET = b"TOP-SECRET-SALARY-TABLE: alice=250000 bob=90000"
alice, bob, mal, adm = client("alice"), client("bob"), client("mallory"), client("admin")
A = upload(alice, "salaries_<script>alert(1)</script>.txt", SECRET)
M = upload(mal, "mallory_notes.txt", b"mallory private notes")

hdr("T1  Unauthorized document access")
say("Threat: mallory (no ACL entry) reads alice's confidential document.  Asset: document contents.")
r1, r2, r3 = mal.get(f"/doc/{A}"), mal.get(f"/doc/{A}/download"), mal.post(f"/doc/{A}/verify", data={"csrf": tok(mal)})
check("view page -> 404", r1.status_code == 404, r1.status_code)
check("download -> 404 and no plaintext in body", r2.status_code == 404 and SECRET not in r2.data, r2.status_code)
check("verify -> 404", r3.status_code == 404, r3.status_code)
check("alice can still download", alice.get(f"/doc/{A}/download").data == SECRET)
check("denied attempts audited", len(rows("SELECT 1 FROM audit_log WHERE actor='mallory' AND action='access_denied'")) >= 3)

hdr("T2  Identifier manipulation (IDOR)")
say("Threat: mallory edits the document id in requests.  Asset: other users' documents.")
say(f"  alice's id: {A}  (UUID4, random)  mallory's id: {M}")
for guess in ["1", "2", "0", "../" + A, A.upper(), A[:-1] + "0", "' OR '1'='1"]:
    rr = mal.get(f"/doc/{guess}/download")
    check(f"GET /doc/{guess[:40]}/download", rr.status_code in (404,), rr.status_code)
for ep, extra in [("update", {"file": ("x.txt", b"evil")}), ("delete", {}), ("share", {"username": "mallory", "role": "viewer"}),
                  ("revoke", {"user_id": "1"})]:
    rr = post(mal, f"/doc/{A}/{ep}", **extra)
    check(f"POST /doc/<alice>/{ep}", rr.status_code == 404, rr.status_code)
check("alice's document untouched", alice.get(f"/doc/{A}/download").data == SECRET)

hdr("T3  Storage exposure (attacker copies storage/ folder and database file)")
say("Threat: offline theft of disk.  Asset: confidentiality of stored data.")
blob = open(blob_of(A), "rb").read()
check("plaintext marker absent from ciphertext file", b"SALARY" not in blob and b"250000" not in blob)
check("filename (incl. <script>) absent from DB file", b"salaries" not in open(DB, "rb").read())
say(f"  ciphertext file name : {os.path.basename(blob_of(A))}   (random, unrelated to document id)")
say(f"  ciphertext length    : {len(blob)} bytes = 12 nonce + {len(SECRET)} data + 16 GCM tag")
say(f"  first 32 bytes (hex) : {blob[:32].hex()}")
u = rows("SELECT username, substr(hex(enc_priv_key),1,48) k FROM users WHERE username='alice'")[0]
say(f"  alice enc_priv_key   : {u['k']}...  (AES-GCM under scrypt(password))")
try:
    cu.aes_decrypt(b"\x00" * 32, blob, f"{A}|1".encode()); check("guessed key decrypts", False)
except InvalidTag:
    check("decryption with wrong key fails (InvalidTag)", True)
say("  CAN be learned : file count, sizes, timestamps, usernames, owner/share graph, public keys, roles, audit metadata.")
say("  CANNOT be learned: contents, filenames, document keys, private keys (need a user's password).")

hdr("T4  Document modification outside the application")
say("Threat: attacker with disk write access alters / swaps stored ciphertext.  Asset: integrity.")
B = upload(alice, "second.txt", b"second doc")
path = blob_of(A); orig = open(path, "rb").read()
tam = bytearray(orig); tam[20] ^= 1; open(path, "wb").write(tam)
r = alice.get(f"/doc/{A}/download"); check("(a) 1-bit flip, file only -> 409", r.status_code == 409, r.status_code)
scan = adm.post("/admin/integrity", data={"csrf": tok(adm)}, follow_redirects=True)
check("(a) admin keyless scan flags it", b"TAMPERED" in scan.data and A.encode() in scan.data)
sql("UPDATE documents SET ct_sha256=? WHERE id=?", __import__("hashlib").sha256(bytes(tam)).hexdigest(), A)
r = alice.get(f"/doc/{A}/download"); body = alice.post(f"/doc/{A}/verify", data={"csrf": tok(alice)}, follow_redirects=True).data
check("(b) attacker also fixes DB hash -> GCM tag still fails", r.status_code == 409 and b"tag invalid" in body, r.status_code)
open(path, "wb").write(open(blob_of(B), "rb").read())
sql("UPDATE documents SET ct_sha256=? WHERE id=?", __import__("hashlib").sha256(open(path, "rb").read()).hexdigest(), A)
r = alice.get(f"/doc/{A}/download"); check("(c) swap in another doc's valid ciphertext (hash patched) -> AAD binding rejects", r.status_code == 409, r.status_code)
open(path, "wb").write(orig)
sql("UPDATE documents SET ct_sha256=? WHERE id=?", cu.sha256_hex(orig), A)
check("(d) restoring original -> OK again", alice.get(f"/doc/{A}/download").data == SECRET)
check("integrity failures audited", len(rows("SELECT 1 FROM audit_log WHERE outcome='integrity_failure'")) >= 3)

hdr("T5  Privilege misuse")
say("Threat: viewer / normal user performs operations above their role.")
check("share to bob as viewer (owner action)", "Shared" in alice.post(f"/doc/{A}/share", data={"username": "bob", "role": "viewer", "hours": "0", "csrf": tok(alice)}, follow_redirects=True).data.decode())
for ep, extra in [("update", {"file": ("x.txt", b"evil")}), ("delete", {}), ("share", {"username": "mallory", "role": "viewer"}), ("revoke", {"user_id": "2"})]:
    rr = post(bob, f"/doc/{A}/{ep}", **extra); check(f"viewer bob POST /{ep} -> 403", rr.status_code == 403, rr.status_code)
check("normal user -> /admin = 403", bob.get("/admin").status_code == 403)
check("normal user -> /admin/audit = 403", bob.get("/admin/audit").status_code == 403)
check("admin cannot read alice's document (404, no wrapped key)", adm.get(f"/doc/{A}/download").status_code == 404)
check("document unchanged", alice.get(f"/doc/{A}/download").data == SECRET)

hdr("T6  Permission revocation + expiry")
say("Threat: bob keeps using a share after it was withdrawn.")
check("bob downloads before revoke", bob.get(f"/doc/{A}/download").data == SECRET)
saved_copy = bob.get(f"/doc/{A}/download").data
old_wrapped = rows("SELECT wrapped_dek FROM doc_access WHERE doc_id=? AND user_id=3", A)[0]["wrapped_dek"]
bob_priv = None
bid = rows("SELECT id FROM users WHERE username='bob'")[0]["id"]
ver_before = rows("SELECT version FROM documents WHERE id=?", A)[0]["version"]
alice.post(f"/doc/{A}/revoke", data={"user_id": bid, "csrf": tok(alice)})
check("bob download after revoke -> 404", bob.get(f"/doc/{A}/download").status_code == 404)
check("bob page after revoke -> 404", bob.get(f"/doc/{A}").status_code == 404)
check("key rotated (version bumped)", rows("SELECT version FROM documents WHERE id=?", A)[0]["version"] == ver_before + 1)
check("alice still reads after rotation", alice.get(f"/doc/{A}/download").data == SECRET)
from app import UNLOCKED
with bob.session_transaction() as s: bob_priv = UNLOCKED[s["sid"]]
old_dek = cu.unwrap_dek(bob_priv, old_wrapped)
try:
    cu.aes_decrypt(old_dek, open(blob_of(A), "rb").read(), f"{A}|{ver_before+1}".encode()); check("old key opens new ciphertext", False)
except InvalidTag:
    check("bob's previously unwrapped DEK cannot open the re-encrypted file", True)
say(f"  LIMITATION: bob's earlier download ({len(saved_copy)} bytes) is still on his machine - revocation cannot recall copies.")
alice.post(f"/doc/{A}/share", data={"username": "bob", "role": "viewer", "hours": "1", "csrf": tok(alice)})
check("time-limited share works", bob.get(f"/doc/{A}/download").status_code == 200)
sql("UPDATE doc_access SET expires_at=? WHERE doc_id=? AND user_id=?", time.time() - 5, A, bid)
check("after expiry -> 404", bob.get(f"/doc/{A}/download").status_code == 404)

hdr("T7  Audit tampering")
say("Threat: attacker (or malicious admin) edits/deletes audit records.")
import audit as au
KEY, ANCH = app.config["AUDIT_KEY"], app.config["ANCHOR_PATH"]
def chain_of(path):
    c = sqlite3.connect(path); c.row_factory = sqlite3.Row
    try: return au.verify_chain(c, KEY, ANCH)
    finally: c.close()
for q in ["UPDATE audit_log SET actor='nobody' WHERE seq=3", "DELETE FROM audit_log WHERE seq=3"]:
    try: sql(q); check(q, False)
    except sqlite3.DatabaseError as e: check(f"layer 1: '{q.split(' WHERE')[0]}' blocked by trigger", True, e)
check("intact log verifies as OK", chain_of(DB)["ok"], chain_of(DB))
last = rows("SELECT MAX(seq) m FROM audit_log")[0]["m"]
def tampered_copy(name, *stmts):
    p = os.path.join(inst, name); shutil.copy(DB, p)
    c = sqlite3.connect(p); c.execute("DROP TRIGGER audit_no_update"); c.execute("DROP TRIGGER audit_no_delete")
    for st in stmts: c.execute(st)
    c.commit(); c.close(); return chain_of(p)
r = tampered_copy("a.db", "UPDATE audit_log SET actor='nobody' WHERE seq=5")
check("layer 2 (a): triggers dropped, row edited -> detected", not r["ok"] and r["bad_seq"] == 5, r)
r = tampered_copy("b.db", "DELETE FROM audit_log WHERE seq=7")
check("layer 2 (b): triggers dropped, middle row deleted -> detected", not r["ok"] and "chain broken" in r["reason"], r)
r = tampered_copy("c.db", f"DELETE FROM audit_log WHERE seq={last}")
check("layer 3 (c): last row deleted (tail truncation) -> detected by anchor", not r["ok"] and "truncated" in r["reason"], r)
say("  Attacker without the server's audit key cannot recompute valid HMACs, so edits cannot be 'repaired'.")
# finally show the admin UI reporting tampering on the live DB
c = sqlite3.connect(DB); c.execute("DROP TRIGGER audit_no_update"); c.execute("UPDATE audit_log SET actor='nobody' WHERE seq=5"); c.commit(); c.close()
res = adm.get("/admin/audit"); check("admin UI banner shows TAMPERING DETECTED", b"TAMPERING DETECTED" in res.data and b"HMAC mismatch" in res.data)

hdr("T8  Additional tests (course topics: CSRF, SQLi, XSS, brute force)")
anon = client()
r = anon.post("/login", data={"username": "alice", "password": "x"}); check("CSRF: POST without token -> 400", r.status_code == 400)
r = alice.post(f"/doc/{B}/delete", data={}); check("CSRF: authenticated delete without token -> 400, doc survives", r.status_code == 400 and alice.get(f"/doc/{B}").status_code == 200)
r = anon.post("/login", data={"username": "admin' OR '1'='1' --", "password": "x", "csrf": tok(anon)}); check("SQLi: classic payload in username -> no login", r.status_code == 200 and b"Invalid" in r.data)
check("SQLi: table still intact", rows("SELECT COUNT(*) c FROM users")[0]["c"] == 4)
page = alice.get("/dashboard").data
check("XSS: <script> in filename neutralised (sanitised + auto-escaped)", b"<script>alert(1)" not in page and b"salaries_script" in page)
lk = client()
for i in range(5): lk.post("/login", data={"username": "bob", "password": "wrong", "csrf": tok(lk)})
r = lk.post("/login", data={"username": "bob", "password": "BobTest#2026", "csrf": tok(lk)})
check("Brute force: 5 failures lock account even for correct password", r.status_code == 200 and b"Invalid" in r.data)
r = alice.get("/dashboard"); check("Security headers present", r.headers.get("X-Content-Type-Options") == "nosniff" and "frame-ancestors" in r.headers["Content-Security-Policy"])
logs = " ".join(str(tuple(x)) for x in rows("SELECT * FROM audit_log"))
check("Logs contain no passwords/contents", "Test#2026" not in logs and "TOP-SECRET" not in logs)

hdr(f"SUMMARY: {sum(RESULTS)}/{len(RESULTS)} checks passed")
open(os.path.join(os.path.dirname(__file__), "evidence.txt"), "w").write("\n".join(OUT))
shutil.rmtree(inst, ignore_errors=True)
sys.exit(0 if all(RESULTS) else 1)
