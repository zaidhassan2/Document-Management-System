import sqlite3
from flask import g, current_app

SCHEMA = """
CREATE TABLE users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL,              -- scrypt hash (authentication only)
  role TEXT NOT NULL CHECK(role IN ('admin','user')),
  pub_key BLOB NOT NULL,              -- RSA public key (DER)
  enc_priv_key BLOB NOT NULL,         -- RSA private key, AES-GCM encrypted under password-derived KEK
  failed INTEGER NOT NULL DEFAULT 0,
  locked_until REAL NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at REAL NOT NULL);
CREATE TABLE documents(
  id TEXT PRIMARY KEY,                -- random UUID4 (not guessable / not sequential)
  owner_id INTEGER NOT NULL REFERENCES users(id),
  title_enc BLOB NOT NULL,            -- filename encrypted with the document key
  blob_name TEXT NOT NULL,            -- random name of the ciphertext file in storage/
  size INTEGER NOT NULL,
  version INTEGER NOT NULL,
  ct_sha256 TEXT NOT NULL,            -- hash of ciphertext file (keyless integrity check)
  pt_sha256 TEXT NOT NULL,            -- hash of plaintext (checked after decryption)
  signature BLOB NOT NULL,            -- RSA-PSS signature by last writer over doc_id|pt_sha256
  signer_id INTEGER NOT NULL REFERENCES users(id),
  created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE doc_access(
  doc_id TEXT NOT NULL REFERENCES documents(id),
  user_id INTEGER NOT NULL REFERENCES users(id),
  role TEXT NOT NULL CHECK(role IN ('owner','editor','viewer')),
  wrapped_dek BLOB NOT NULL,          -- document key wrapped with THIS user's RSA public key
  expires_at REAL,                    -- NULL = no expiry
  granted_by INTEGER NOT NULL, granted_at REAL NOT NULL,
  PRIMARY KEY(doc_id, user_id));
CREATE TABLE audit_log(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL,
  ip TEXT NOT NULL, outcome TEXT NOT NULL, detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL, entry_hash TEXT NOT NULL);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
  BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
  BEGIN SELECT RAISE(ABORT,'audit_log is append-only'); END;
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DB_PATH"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


def close_db(_=None):
    d = g.pop("db", None)
    if d is not None:
        d.close()


def init_db(path):
    c = sqlite3.connect(path)
    c.executescript(SCHEMA)
    c.commit()
    c.close()
