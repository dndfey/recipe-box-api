"""Practice only. Check expected behavior with isolated fixtures, no external requests."""
from datetime import datetime, timedelta, timezone
from secrets import token_urlsafe
from sqlite3 import connect
from unittest.mock import patch
from contextlib import closing

from test_api import ApiTests
from auth import verify_password


def check(condition, label):
    if not condition:
        raise AssertionError(label)


def run(fixture):
    client = fixture.client
    check(fixture.register().status_code == 201, "register owner")
    owner = fixture.bearer()
    with patch("tokens.datetime") as clock:
        clock.now.return_value = datetime.now(timezone.utc) - timedelta(minutes=20)
        expired = fixture.bearer()

    def account(name):
        password = token_urlsafe(26)
        reg = fixture.register(username=name, email=name + "@example.test", password=password)
        check(reg.status_code == 201, "register fixture")
        return fixture.bearer(username=name, password=password)

    reader = account("reader")
    manager = account("manager")
    with closing(connect(fixture.database)) as db:
        # Give one fixture the admin role in this temporary database only.
        with db:
            db.execute("UPDATE users SET role = 'admin' WHERE username = ?", ("manager",))
        uid, stored = db.execute("SELECT id, password_hash FROM users ORDER BY id LIMIT 1").fetchone()
        secret = fixture.fields['password']
        check(stored != secret and verify_password(stored, secret), "stored password")
        print("Automated practice checks | temporary SQLite and Flask test client")
        print("users.id", uid, "| password_hash", stored.split('$')[0], "| length", len(stored),
              "| plaintext match False | password verification True")
        recipe = dict(title="Apple pie", ingredients="apples", is_public=False)
        created = client.post("/recipes", headers=owner, json=recipe)
        check(created.status_code == 201, "owner create")
        route = "/recipes/" + str(created.json["id"])
        def tables():
            return tuple(db.execute("SELECT * FROM " + table + " ORDER BY id").fetchall()
                         for table in ("recipes", "users"))
        def read():
            result = client.get(route, headers=owner)
            check(result.status_code == 200, "owner read")
            return result.json

        print("Identity | Request | Expected | Observed | State after request")
        print("Owner | POST /recipes | 201 |", created.status_code, "| created", route)
        check(read() == created.json, "initial owner read")
        for who, auth, method, expected in [
            ("Guest", {}, "PATCH", 401),
            ("Expired", expired, "PATCH", 401),
            ("Reader", reader, "PATCH", 403),
            ("Guest", {}, "DELETE", 401),
            ("Reader", reader, "DELETE", 403),
            ("Reader", reader, "GET", 404),
            ("Owner", owner, "PATCH", 200),
        ]:
            before = read()
            snapshot = tables()
            body = {"json": {"title": "Pear pie"}} if method == "PATCH" else {}
            result = client.open(route, method=method, headers=auth, **body)
            check(result.status_code == expected, (who, method, result.status_code))
            after = read()
            if expected == 200:
                check(after == dict(before, title="Pear pie") and before != after, "owner change")
                state = "Apple pie to Pear pie, other fields identical"
            else:
                check(after == before and snapshot == tables(), "denied request changed data")
                state = "identical owner read and DB rows"
            print(who, "|", method, route, "|", expected, "|", result.status_code, "|", state)
        for who, auth, expected in [("Reader", reader, 403), ("Admin", manager, 200)]:
            snapshot = tables()
            result = client.get("/admin/users", headers=auth)
            check(result.status_code == expected and snapshot == tables(), "admin policy")
            if expected == 200:
                check(len(result.json) == 3 and all(set(r) == {"id","username","role"} for r in result.json), "fields")
            else:
                check(set(result.json) == {"error"}, "admin list hidden")
            print(who, "| GET /admin/users |", expected, "|", result.status_code, "| unchanged;",
                  "3 users, id/username/role only" if expected == 200 else "no user data")
        check(read()["title"] == "Pear pie", "before owner delete")
        deleted = client.delete(route, headers=owner)
        readback = client.get(route, headers=owner)
        check(deleted.status_code == 204 and readback.status_code == 404, "owner delete")
        check(db.execute("SELECT 1 FROM recipes WHERE id=?", (created.json["id"],)).fetchone() is None, "removed")
        print("Owner | DELETE", route, "| 204 |", deleted.status_code, "| subsequent GET 404, row gone")
        print("All listed expectations matched. Applies only to these local cases.")


if __name__ == "__main__":
    case = ApiTests()
    try:
        case.setUp()
        run(case)
    finally:
        case.doCleanups()
