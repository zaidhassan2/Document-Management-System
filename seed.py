"""Create DEMO accounts (demo passwords only - never reuse real passwords)."""
from app import create_app, make_user
from db import get_db
app = create_app()
with app.app_context():
    db = get_db()
    for name, pw, role in [("admin", "AdminDemo#2026", "admin"), ("alice", "AliceDemo#2026", "user"),
                           ("bob", "BobDemo#2026", "user"), ("mallory", "MalloryDemo#2026", "user")]:
        try:
            make_user(db, name, pw, role); print("created", name, "/", pw, f"({role})")
        except Exception as e:
            print("skip", name, e)
