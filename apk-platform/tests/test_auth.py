import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest
from fastapi.testclient import TestClient

from apps.api import db, main

APK = b"PK" + os.urandom(4000)


@pytest.fixture()
def clients(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(main, "STORAGE_DIR", tmp_path)
    with TestClient(main.app) as a, TestClient(main.app) as b:
        yield a, b


def upload(client):
    return client.post("/v1/samples/upload", files={"file": ("a.apk", APK)}).json()["sample_id"]


def test_guest_samples_are_private_to_the_browser(clients):
    a, b = clients
    sid = upload(a)
    assert a.get("/v1/samples").json()["total"] == 1
    assert b.get("/v1/samples").json()["total"] == 0
    assert b.get(f"/v1/samples/{sid}").status_code == 404
    assert b.get(f"/v1/samples/{sid}/report.pdf").status_code == 404


def test_signup_keeps_guest_samples_and_login_elsewhere_sees_them(clients):
    a, b = clients
    sid = upload(a)
    r = a.post("/v1/auth/signup", json={"name": "Lulu", "email": "L@x.tw", "password": "password1"})
    assert r.status_code == 200 and r.json()["user"]["email"] == "l@x.tw"
    assert a.get("/v1/samples").json()["total"] == 1

    a.post("/v1/auth/logout")
    assert a.get("/v1/auth/me").json()["user"] is None
    assert a.get("/v1/samples").json()["total"] == 0

    assert b.post("/v1/auth/login", json={"email": "l@x.tw", "password": "nope"}).status_code == 401
    assert b.post("/v1/auth/login", json={"email": "l@x.tw", "password": "password1"}).status_code == 200
    assert b.get("/v1/samples").json()["total"] == 1
    assert b.get(f"/v1/samples/{sid}").status_code == 200


def test_signup_validation(clients):
    a, _ = clients
    ok = {"name": "Lulu", "email": "l@x.tw", "password": "password1"}
    assert a.post("/v1/auth/signup", json=ok).status_code == 200
    assert a.post("/v1/auth/signup", json=ok).status_code == 409
    assert a.post("/v1/auth/signup", json={**ok, "email": "bad"}).status_code == 400
    assert a.post("/v1/auth/signup", json={**ok, "email": "n@x.tw", "password": "short"}).status_code == 400


def test_contact_message_is_stored(clients):
    a, _ = clients
    body = {"name": "王", "email": "w@x.tw", "topic": "研究合作", "message": "hello there"}
    assert a.post("/v1/contact", json=body).json() == {"ok": True}
    assert a.post("/v1/contact", json={**body, "message": "hi"}).status_code == 400
    conn = db.get_connection()
    assert conn.execute("SELECT topic FROM contact_messages").fetchall() == [("研究合作",)]
    conn.close()
