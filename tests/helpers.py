"""Допоміжний клієнт і функції для тестів VAmPI (чорна/сіра скринька)."""
import json
import os
import re
import uuid
from dataclasses import dataclass

import requests

BASE_URL = os.getenv("VAMPI_URL", "http://127.0.0.1:5000").rstrip("/")
TIMEOUT = float(os.getenv("VAMPI_TIMEOUT", "10"))
COVERAGE_FILE = os.getenv("ENDPOINT_COVERAGE_FILE", "endpoint_coverage.json")

# Шаблони шляхів у тому ж вигляді, що й в openapi3.yml (порядок важливий).
_TEMPLATES = [
    (re.compile(r"^/createdb$"), "/createdb"),
    (re.compile(r"^/$"), "/"),
    (re.compile(r"^/me$"), "/me"),
    (re.compile(r"^/users/v1$"), "/users/v1"),
    (re.compile(r"^/users/v1/_debug$"), "/users/v1/_debug"),
    (re.compile(r"^/users/v1/register$"), "/users/v1/register"),
    (re.compile(r"^/users/v1/login$"), "/users/v1/login"),
    (re.compile(r"^/users/v1/[^/]+/email$"), "/users/v1/{username}/email"),
    (re.compile(r"^/users/v1/[^/]+/password$"), "/users/v1/{username}/password"),
    (re.compile(r"^/users/v1/[^/]+$"), "/users/v1/{username}"),
    (re.compile(r"^/books/v1$"), "/books/v1"),
    (re.compile(r"^/books/v1/.+$"), "/books/v1/{book_title}"),
]
VISITED = set()  # пари (метод, шаблон шляху) для метрики покриття кінцевих точок


def _record(method, path):
    for pattern, template in _TEMPLATES:
        if pattern.match(path):
            VISITED.add((method.upper(), template))
            return


class Api:
    """Тонка обгортка над requests, що веде облік відвіданих кінцевих точок."""

    def __init__(self):
        self.session = requests.Session()

    def request(self, method, path, token=None, **kwargs):
        headers = dict(kwargs.pop("headers", None) or {})
        if token:
            headers["Authorization"] = f"Bearer {token}"
        kwargs.setdefault("timeout", TIMEOUT)
        _record(method, path)
        return self.session.request(method, BASE_URL + path, headers=headers, **kwargs)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, **kw):
        return self.request("POST", path, **kw)

    def put(self, path, **kw):
        return self.request("PUT", path, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)


@dataclass
class User:
    username: str
    password: str
    email: str
    token: str


def body(response):
    """Повертає JSON відповіді або порожній словник, якщо тіло не є JSON."""
    try:
        data = response.json()
    except ValueError:
        return {}
    return data if data is not None else {}


def unique(prefix="u"):
    return f"{prefix}{uuid.uuid4().hex[:10]}"


def login(api, username, password):
    return api.post("/users/v1/login", json={"username": username, "password": password})


def token_of(response):
    data = body(response)
    return data.get("auth_token") if isinstance(data, dict) else None


def register_and_login(api, **extra):
    """Реєструє нового користувача з унікальним ім'ям і виконує вхід."""
    username = unique()
    payload = {"username": username, "password": "Pass-" + uuid.uuid4().hex[:8],
               "email": f"{username}@example.com", **extra}
    reg = api.post("/users/v1/register", json=payload)
    assert reg.status_code == 200, f"Реєстрація не вдалася: {reg.status_code} {reg.text}"
    token = token_of(login(api, username, payload["password"]))
    assert token, "Вхід не повернув auth_token"
    return User(username, payload["password"], payload["email"], token)


def add_book(api, user, title=None, secret=None):
    title = title or unique("book")
    secret = secret or "secret-" + uuid.uuid4().hex[:8]
    r = api.post("/books/v1", token=user.token, json={"book_title": title, "secret": secret})
    assert r.status_code == 200, f"Книгу не додано: {r.status_code} {r.text}"
    return title, secret


def dump_coverage(path, extra=None):
    data = {"covered": sorted([list(p) for p in VISITED])}
    data.update(extra or {})
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
