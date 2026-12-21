"""Request identity and per-recipe permission checks."""

from functools import wraps

import jwt
from flask import g, jsonify, request

from database import get_db
from tokens import read_token


def current_user():
    """Verify the bearer token before using its identity to load an account."""
    auth = request.headers.get("Authorization", "").split()
    if len(auth) != 2 or auth[0].lower() != "bearer":
        return None
    try:
        claims = read_token(auth[1])
    except jwt.ExpiredSignatureError:
        raise
    except jwt.InvalidTokenError:
        return None
    if (
        get_db()
        .execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (claims["jti"],))
        .fetchone()
    ):
        return None
    subject = claims["sub"]
    if not subject.isascii() or not subject.isdigit() or len(subject) > 18:
        return None
    user = (
        get_db()
        .execute("SELECT id, username, role FROM users WHERE id = ?", (int(subject),))
        .fetchone()
    )
    if user is not None:
        g.claims = claims
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        g.user = current_user()
        if g.user is None:
            return (
                jsonify(error="authentication required"),
                401,
                {"WWW-Authenticate": "Bearer"},
            )
        return view(*args, **kwargs)

    return wrapped


def optional_login(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        g.user = None
        if "Authorization" in request.headers:
            g.user = current_user()
            if g.user is None:
                return (
                    jsonify(error="authentication required"),
                    401,
                    {"WWW-Authenticate": "Bearer"},
                )
        return view(*args, **kwargs)

    return wrapped


def may_manage(recipe):
    return g.user is not None and (
        g.user["id"] == recipe["owner_id"] or g.user["role"] == "admin"
    )


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user["role"] != "admin":
            return jsonify(error="forbidden"), 403
        return view(*args, **kwargs)

    return wrapped


def owner_required(view):
    @wraps(view)
    @login_required
    def wrapped(recipe_id, *args, **kwargs):
        recipe = (
            get_db()
            .execute("SELECT * FROM recipes WHERE id = ?", (recipe_id,))
            .fetchone()
        )
        if recipe is None:
            return jsonify(error="recipe not found"), 404
        if not may_manage(recipe):
            return jsonify(error="forbidden"), 403
        return view(recipe_id, *args, **kwargs)

    return wrapped
