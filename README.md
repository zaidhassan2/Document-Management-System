# SDMS - Secure Document Management System (CS3002 Information Security Project)

Flask + SQLite prototype. Documents are encrypted on the server **before** being stored (AES-256-GCM envelope
encryption, per-user RSA key wrapping), shared user-to-user with revocation + key rotation, integrity-verified
(SHA-256 + GCM tag + RSA-PSS signature) and every security event goes into a tamper-evident audit log.
All crypto uses the `cryptography` (pyca) library - nothing is implemented from scratch.

## Setup (Windows / Linux / macOS, Python 3.10+)
```
python -m venv venv
venv\Scripts\activate          # Linux/macOS:  source venv/bin/activate
pip install -r requirements.txt
python seed.py                 # creates DEMO users: admin, alice, bob, mallory  (demo passwords printed)
python app.py                  # open http://127.0.0.1:5000
```
Demo logins (test data only, no real secrets): `admin / AdminDemo#2026`, `alice / AliceDemo#2026`,
`bob / BobDemo#2026`, `mallory / MalloryDemo#2026`. New users can also self-register (password >= 10 chars).
To reset everything delete the `instance/` folder. For HTTPS deployments set `SDMS_HTTPS=1` (Secure cookies).

## Run the security tests (covers all 7 required scenarios + CSRF/SQLi/XSS/brute-force)
```
python tests/run_security_tests.py      # prints PASS/FAIL, writes tests/evidence.txt
```

## 5-minute demo script
1. Login as **alice**, upload a file -> note the random document ID and the encrypted name on disk (`instance/storage/*.bin`).
2. Share it with **bob** as viewer (1 hour). Login as bob (other browser/private window) -> download works.
3. Login as **mallory**, paste alice's document URL -> 404. Edit the ID -> 404.
4. As alice, **Revoke** bob -> bob gets 404; "version" increased (key rotated).
5. Flip one byte in the `.bin` file, click **Verify integrity** -> failure message.
6. Login as **admin** -> Admin page shows metadata only; **Audit log** shows chain status OK. Try opening alice's doc as admin -> 404.

## Layout
```
app.py            routes, authorization choke-point (get_access), document service
crypto_utils.py   thin wrappers over pyca/cryptography (AES-GCM, RSA-OAEP, RSA-PSS, scrypt, SHA-256)
audit.py          HMAC hash-chained audit log + verification
db.py             schema (+ append-only triggers on audit_log)
seed.py           demo accounts          templates/ static/   UI
tests/            run_security_tests.py + evidence.txt        docs/architecture.png
instance/         created at runtime: sdms.db, storage/, secret.key, audit_anchor.txt  (never commit)
```
## Libraries / sources
Flask (BSD), cryptography/pyca (Apache-2.0/BSD), Werkzeug (scrypt password hashing). Design references are listed in the report.
# Document-Management-System
