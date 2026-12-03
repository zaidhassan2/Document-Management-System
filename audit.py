"""Tamper-evident audit log: HMAC hash chain + append-only triggers + external anchor file."""
import hmac, hashlib, json, time, threading
from flask import request, has_request_context, current_app
from db import get_db

_lock = threading.Lock()
GENESIS = "0" * 64


def _entry_hash(key, fields):
    return hmac.new(key, json.dumps(fields, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()


def log(actor, action, target="", outcome="ok", detail=""):
    """Never pass passwords, keys or document contents here."""
    db = get_db()
    key = current_app.config["AUDIT_KEY"]
    ip = request.remote_addr if has_request_context() else "-"
    with _lock:
        row = db.execute("SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        prev = row["entry_hash"] if row else GENESIS
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        f = [ts, actor, action, str(target)[:80], ip or "-", outcome, str(detail)[:200], prev]
        h = _entry_hash(key, f)
        db.execute("INSERT INTO audit_log(ts,actor,action,target,ip,outcome,detail,prev_hash,entry_hash) "
                   "VALUES(?,?,?,?,?,?,?,?,?)", (*f, h))
        db.commit()
        with open(current_app.config["ANCHOR_PATH"], "w") as fh:   # stand-in for WORM / remote log server
            fh.write(h)


def verify_chain(db, key, anchor_path):
    prev, n, last = GENESIS, 0, GENESIS
    for r in db.execute("SELECT * FROM audit_log ORDER BY seq"):
        f = [r["ts"], r["actor"], r["action"], r["target"], r["ip"], r["outcome"], r["detail"], r["prev_hash"]]
        if r["prev_hash"] != prev:
            return {"ok": False, "checked": n, "bad_seq": r["seq"], "reason": "chain broken (entry deleted or reordered)"}
        if not hmac.compare_digest(_entry_hash(key, f), r["entry_hash"]):
            return {"ok": False, "checked": n, "bad_seq": r["seq"], "reason": "entry content modified (HMAC mismatch)"}
        prev = last = r["entry_hash"]
        n += 1
    try:
        anchor = open(anchor_path).read().strip()
    except FileNotFoundError:
        anchor = GENESIS
    if anchor != last:
        return {"ok": False, "checked": n, "bad_seq": None, "reason": "tail truncated (head differs from anchor)"}
    return {"ok": True, "checked": n, "bad_seq": None, "reason": "chain intact"}
