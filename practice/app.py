"""Recipe Box API: course implementation of registration and signed login."""

import secrets
import sqlite3
import time

import jwt
from flask import Flask, g, jsonify, request

from access import (
    admin_required,
    login_required,
    may_manage,
    optional_login,
    owner_required,
)
from auth import hash_password, verify_password
from database import close_db, get_db
from tokens import issue_token

app = Flask(__name__)
app.config["DATABASE"] = "recipes.db"
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
app.teardown_appcontext(close_db)


def recipe_to_dict(row):
    return {
        "id": row["id"],
        "title": row["title"],
        "ingredients": row["ingredients"],
        "instructions": row["instructions"],
        "is_public": bool(row["is_public"]),
        "owner_id": row["owner_id"],
    }


@app.errorhandler(jwt.ExpiredSignatureError)
def expired_token(error):
    return (
        jsonify(error="Token has expired. Log in again."),
        401,
        {"WWW-Authenticate": "Bearer"},
    )


@app.post("/logout")
@login_required
def logout():
    db = get_db()
    with db:
        db.execute(
            "DELETE FROM revoked_tokens WHERE expires_at <= ?", (int(time.time()),)
        )
        db.execute(
            "INSERT OR IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)",
            (g.claims["jti"], g.claims["exp"]),
        )
    return "", 204


@app.get("/admin/users")
@admin_required
def list_users():
    rows = get_db().execute("SELECT id, username, role FROM users ORDER BY id")
    return jsonify([dict(row) for row in rows])


@app.get("/me")
@login_required
def profile():
    return jsonify(id=g.user["id"], username=g.user["username"]), 200


@app.get("/")
def hello():
    return jsonify({"message": "Recipe Box API", "recipes": "/recipes"})


@app.post("/register")
def register():
    data = request.get_json(silent=True)
    fields = ("username", "email", "password")
    if not isinstance(data, dict) or not all(
        isinstance(data.get(key), str) and data[key].strip() for key in fields
    ):
        return jsonify({"error": "username, email and password are required"}), 400
    username = data["username"].strip()
    email = data["email"].strip().casefold()
    password = data["password"]
    if len(username) > 80 or len(email) > 254 or len(password) > 1024:
        return jsonify({"error": "field too long"}), 400
    if len(password) < 8 or email.count("@") != 1 or not all(email.split("@")):
        return jsonify(
            {"error": "invalid email or password shorter than 8 characters"}
        ), 400
    password_hash = hash_password(password)
    db = get_db()
    try:
        with db:
            cur = db.execute(
                "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
                (username, email, password_hash),
            )
    except sqlite3.IntegrityError as error:
        if not str(error).startswith("UNIQUE constraint failed: users."):
            raise
        return jsonify({"error": "username or email already registered"}), 409
    return jsonify({"id": cur.lastrowid, "username": username, "email": email}), 201


# Check a dummy value for unknown users so both paths perform a password check.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(32))


@app.post("/login")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not all(
        isinstance(data.get(key), str) and data[key].strip()
        for key in ("username", "password")
    ):
        return jsonify({"error": "username and password are required"}), 400
    if len(data["username"].strip()) > 80 or len(data["password"]) > 1024:
        return jsonify({"error": "field too long"}), 400
    user = (
        get_db()
        .execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (data["username"].strip(),),
        )
        .fetchone()
    )
    stored_hash = user["password_hash"] if user else _DUMMY_HASH
    valid = verify_password(stored_hash, data["password"])
    if user is None or not valid:
        return jsonify({"error": "invalid credentials"}), 401
    token = issue_token(user["id"])
    return jsonify(
        {"id": user["id"], "username": user["username"], "access_token": token}
    ), 200


@app.get("/recipes")
@optional_login
def list_recipes():
    term = request.args.get("q", "").strip()
    viewer = g.user["id"] if g.user is not None else None
    is_admin = g.user is not None and g.user["role"] == "admin"
    rows = (
        get_db()
        .execute(
            "SELECT * FROM recipes WHERE (is_public = 1 OR owner_id = ? OR ? = 1) "
            "AND instr(lower(title), lower(?)) > 0 ORDER BY id",
            (viewer, int(is_admin), term),
        )
        .fetchall()
    )
    return jsonify([recipe_to_dict(r) for r in rows])


@app.get("/recipes/<int:recipe_id>")
@optional_login
def get_recipe(recipe_id):
    row = (
        get_db().execute("SELECT * FROM recipes WHERE id = ?", (recipe_id,)).fetchone()
    )
    if row is None or (not row["is_public"] and not may_manage(row)):
        return jsonify({"error": "recipe not found"}), 404
    return jsonify(recipe_to_dict(row))


def valid_recipe(data, *, partial=False):
    if not isinstance(data, dict) or not data:
        return False
    if "owner_id" in data:
        return False
    for key in ("title", "ingredients"):
        if partial and key not in data:
            continue
        if not isinstance(data.get(key), str) or not data[key].strip():
            return False
    return isinstance(data.get("is_public", True), bool) and isinstance(
        data.get("instructions", ""), str
    )


@app.post("/recipes")
@login_required
def create_recipe():
    data = request.get_json(silent=True)
    if not valid_recipe(data):
        return jsonify({"error": "title and ingredients are required"}), 400
    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO recipes (title, ingredients, instructions, is_public, owner_id)"
            " VALUES (?, ?, ?, ?, ?)",
            (
                data["title"],
                data["ingredients"],
                data.get("instructions", ""),
                1 if data.get("is_public", True) else 0,
                g.user["id"],
            ),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    row = db.execute("SELECT * FROM recipes WHERE id = ?", (cur.lastrowid,)).fetchone()
    return jsonify(recipe_to_dict(row)), 201


@app.patch("/recipes/<int:recipe_id>")
@owner_required
def update_recipe(recipe_id):
    data = request.get_json(silent=True)
    if not valid_recipe(data, partial=True):
        return jsonify({"error": "invalid recipe data"}), 400
    fields, values = [], []
    for column in ("title", "ingredients", "instructions"):
        if column in data:
            fields.append(f"{column} = ?")
            values.append(data[column])
    if "is_public" in data:
        fields.append("is_public = ?")
        values.append(1 if data["is_public"] else 0)
    if not fields:
        return jsonify({"error": "nothing to update"}), 400
    values.append(recipe_id)
    db = get_db()
    try:
        cur = db.execute(f"UPDATE recipes SET {', '.join(fields)} WHERE id = ?", values)
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"error": "a recipe with that title already exists"}), 409
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    row = db.execute("SELECT * FROM recipes WHERE id = ?", (recipe_id,)).fetchone()
    return jsonify(recipe_to_dict(row))


@app.delete("/recipes/<int:recipe_id>")
@owner_required
def delete_recipe(recipe_id):
    db = get_db()
    cur = db.execute("DELETE FROM recipes WHERE id = ?", (recipe_id,))
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "recipe not found"}), 404
    return "", 204


if __name__ == "__main__":
    app.run()
