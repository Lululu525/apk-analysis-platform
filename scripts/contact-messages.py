"""Print the messages people sent from the 聯絡我們 page (newest first).

Usage:  python scripts/contact-messages.py [how-many]
"""
import sqlite3
import sys
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "apk-platform" / "metadata" / "metadata.db"
limit = int(sys.argv[1]) if len(sys.argv) > 1 else 20

conn = sqlite3.connect(DB)
try:
    rows = conn.execute(
        "SELECT created_at, name, email, topic, message FROM contact_messages ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
except sqlite3.OperationalError:
    rows = []
conn.close()

if not rows:
    print("目前沒有任何留言。")
for created_at, name, email, topic, message in rows:
    print(f"[{created_at[:16].replace('T', ' ')}] {topic}｜{name} <{email}>")
    print(f"  {message}\n")
