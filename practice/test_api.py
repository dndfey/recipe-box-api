"""Integration tests. Every test starts with a fresh, temporary SQLite DB."""

import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app
from auth import verify_password
from tokens import read_token


class ApiTests(unittest.TestCase):
    def setUp(self):
        key_patch = patch.dict(
            os.environ, {"RECIPE_JWT_SECRET": secrets.token_urlsafe(48)}
        )
        key_patch.start()
        self.addCleanup(key_patch.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.database = self.directory / "recipes.db"
        self.initialize()
        db_patch = patch.dict(app.app.config, {"DATABASE": str(self.database)})
        db_patch.start()
        self.addCleanup(db_patch.stop)
        self.client = app.app.test_client()
        self.fields = {
            "username": "demo",
            "email": "demo@example.test",
            "password": secrets.token_urlsafe(22),
        }

    def initialize(self):
        path = Path(__file__).resolve().parent / "init_db.py"
        subprocess.run(
            [sys.executable, str(path)],
            cwd=self.directory,
            check=True,
            capture_output=True,
        )

    def register(self, **extra):
        return self.client.post("/register", json={**self.fields, **extra})

    def login(self, **extra):
        credentials = {k: self.fields[k] for k in ("username", "password")}
        return self.client.post("/login", json={**credentials, **extra})

    def test_registration_storage_and_repeat_init(self):
        result = self.register()
        self.assertEqual(result.status_code, 201)
        self.assertEqual(set(result.json), {"username", "id", "email"})
        self.initialize()
        db = sqlite3.connect(self.database)
        self.addCleanup(db.close)
        stored = db.execute("SELECT password_hash FROM users").fetchone()[0]
        self.assertNotEqual(stored, self.fields["password"])
        self.assertTrue(verify_password(stored, self.fields["password"]))
        self.assertEqual(db.execute("SELECT COUNT(*) FROM recipes").fetchone()[0], 3)

    def test_registration_conflicts(self):
        self.assertEqual(self.register().status_code, 201)
        self.assertEqual(self.register(username="other").status_code, 409)
        self.assertEqual(self.register(email="other@example.test").status_code, 409)

    def test_login_outcomes(self):
        self.assertEqual(self.register().status_code, 201)
        result = self.login()
        self.assertEqual(result.status_code, 200)
        claims = read_token(result.json["access_token"])
        self.assertEqual(claims["sub"], str(result.json["id"]))
        self.assertEqual(claims["exp"] - claims["iat"], 900)
        self.assertFalse({"password", "password_hash", "email"}.intersection(claims))
        wrong = self.login(password=secrets.token_urlsafe(22))
        unknown = self.login(username="unused")
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(unknown.status_code, 401)
        self.assertEqual(wrong.json, unknown.json)
        self.assertEqual(wrong.json, {"error": "invalid credentials"})

    def test_bad_input(self):
        for path in ("/login", "/register"):
            for data in (
                {},
                [],
                {"username": "demo"},
                {"username": " ", "password": " "},
            ):
                self.assertEqual(self.client.post(path, json=data).status_code, 400)

    def bearer(self, **extra):
        result = self.login(**extra)
        self.assertEqual(result.status_code, 200)
        return {"Authorization": "Bearer " + result.json["access_token"]}

    def test_protected_request(self):
        self.assertEqual(self.register().status_code, 201)
        self.assertEqual(self.client.get("/me").status_code, 401)
        headers = self.bearer()
        result = self.client.get("/me", headers=headers)
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.json, {"id": 1, "username": "demo"})
        recipe = {"title": "Baked pears", "ingredients": "pears"}
        self.assertEqual(self.client.post("/recipes", json=recipe).status_code, 401)
        response = self.client.post("/recipes", json=recipe, headers=headers)
        self.assertEqual(response.status_code, 201)

    def test_logout_and_expiry(self):
        from datetime import datetime, timedelta, timezone

        self.register()
        headers = self.bearer()
        self.assertEqual(self.client.post("/logout", headers=headers).status_code, 204)
        self.assertEqual(self.client.get("/me", headers=headers).status_code, 401)
        with patch("tokens.datetime") as clock:
            clock.now.return_value = datetime.now(timezone.utc) - timedelta(minutes=20)
            expired = self.bearer()
        response = self.client.get("/me", headers=expired)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json, {"error": "Token has expired. Log in again."})
        self.assertEqual(self.client.get("/me", headers=self.bearer()).status_code, 200)

    def test_recipe_ownership(self):
        self.register()
        owner = self.bearer()
        other = {
            "username": "second",
            "email": "second@example.test",
            "password": secrets.token_urlsafe(24),
        }
        self.assertEqual(self.register(**other).status_code, 201)
        visitor = self.bearer(username=other["username"], password=other["password"])
        info = {"title": "Berry tart", "ingredients": "berries", "is_public": False}
        res = self.client.post("/recipes", headers=owner, json=info)
        self.assertEqual(res.status_code, 201)
        self.assertEqual(res.json["owner_id"], 1)
        path = "/recipes/" + str(res.json["id"])
        self.assertEqual(self.client.get(path, headers=owner).status_code, 200)
        self.assertEqual(self.client.get(path, headers=visitor).status_code, 404)
        self.assertEqual(self.client.get(path).status_code, 404)
        public = self.client.get("/recipes").json
        self.assertTrue(public and all(r["is_public"] for r in public))
        self.assertNotIn(res.json, self.client.get("/recipes", headers=visitor).json)
        self.assertIn(res.json, self.client.get("/recipes", headers=owner).json)
        update = {"title": "Blueberry tart"}
        self.assertEqual(self.client.patch(path, json=update).status_code, 401)
        self.assertEqual(
            self.client.patch(path, json=update, headers=visitor).status_code, 403
        )
        self.assertEqual(self.client.delete(path, headers=visitor).status_code, 403)
        self.assertEqual(
            self.client.patch(path, json=update, headers=owner).status_code, 200
        )
        self.assertEqual(self.client.delete(path, headers=owner).status_code, 204)
        self.assertEqual(self.client.get(path, headers=owner).status_code, 404)

    def test_role_policy(self):
        result = self.register(role="admin")
        self.assertEqual(result.status_code, 201)
        member = self.bearer()
        resource = "/admin/users"
        self.assertEqual(self.client.get(resource).status_code, 401)
        self.assertEqual(self.client.get(resource, headers=member).status_code, 403)
        recipe = self.client.post(
            "/recipes",
            headers=member,
            json={"title": "Biscuits", "ingredients": "flour", "is_public": False},
        )
        self.assertEqual(recipe.status_code, 201)
        opts = {
            "username": "manager",
            "email": "manager@example.test",
            "password": secrets.token_urlsafe(20),
        }
        self.assertEqual(self.register(**opts).status_code, 201)
        db = sqlite3.connect(self.database)
        self.addCleanup(db.close)
        with db:
            db.execute(
                "UPDATE users SET role = 'admin' WHERE username = ?",
                (opts["username"],),
            )
        admin = self.bearer(username=opts["username"], password=opts["password"])
        r = self.client.get(resource, headers=admin)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(all(set(row) == {"id", "username", "role"} for row in r.json))
        self.assertIn(recipe.json, self.client.get("/recipes", headers=admin).json)
        path = "/recipes/" + str(recipe.json["id"])
        self.assertEqual(
            self.client.patch(
                path, headers=admin, json={"title": "Biscuits II"}
            ).status_code,
            200,
        )
        self.assertEqual(self.client.delete(path, headers=admin).status_code, 204)
        with db:
            db.execute(
                "UPDATE users SET role = 'user' WHERE username = ?", (opts["username"],)
            )
        self.assertEqual(self.client.get(resource, headers=admin).status_code, 403)

    def test_recipe_input_types(self):
        self.register()
        headers = self.bearer()
        recipe = {"title": "Cornbread", "ingredients": "cornmeal"}
        for body in ([1], {"title": 23}, {**recipe, "is_public": "false"}):
            r = self.client.post("/recipes", json=body, headers=headers)
            self.assertEqual(r.status_code, 400)
        item = self.client.post("/recipes", json=recipe, headers=headers)
        path = "/recipes/" + str(item.json["id"])
        for body in ({"instructions": []}, {"title": " "}, {"is_public": "x"}):
            r = self.client.patch(path, json=body, headers=headers)
            self.assertEqual(r.status_code, 400)

    def test_public_and_private_search(self):
        self.register()
        owner = self.bearer()
        password = secrets.token_urlsafe(24)
        self.register(username="reader", email="reader@example.test", password=password)
        reader = self.bearer(username="reader", password=password)
        for title, visible in [("Mango ice", True), ("Mango cream", False)]:
            response = self.client.post(
                "/recipes",
                json={"title": title, "ingredients": "mango", "is_public": visible},
                headers=owner,
            )
            self.assertEqual(response.status_code, 201)
        query = "/recipes?q=mango"
        for headers in [{}, reader]:
            result = self.client.get(query, headers=headers)
            self.assertEqual(result.status_code, 200)
            self.assertEqual([row["title"] for row in result.json], ["Mango ice"])
        own = self.client.get(query, headers=owner)
        self.assertEqual(
            [row["title"] for row in own.json], ["Mango ice", "Mango cream"]
        )
        self.assertEqual(self.client.get("/recipes?q=cream", headers=reader).json, [])

    def test_owner_field_is_immutable(self):
        self.assertFalse(app.valid_recipe({"owner_id": 2}, partial=True))
        self.assertFalse(
            app.valid_recipe({"owner_id": 2, "title": "Pie"}, partial=True)
        )
        self.register()
        owner = self.bearer()
        password = secrets.token_urlsafe(24)
        self.register(username="reader", email="reader@example.test", password=password)
        reader = self.bearer(username="reader", password=password)
        original = self.client.post(
            "/recipes",
            headers=owner,
            json={"title": "Pear salad", "ingredients": "pears"},
        ).json
        path = "/recipes/" + str(original["id"])
        self.assertEqual(original["owner_id"], 1)
        changed = {"title": "Plum salad", "owner_id": 2}
        self.assertEqual(
            self.client.patch(path, json=changed, headers=reader).status_code, 403
        )
        self.assertEqual(
            self.client.patch(path, json=changed, headers=owner).status_code, 400
        )
        self.assertEqual(self.client.get(path, headers=owner).json, original)
