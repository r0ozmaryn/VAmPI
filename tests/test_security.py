"""Безпекові тести: TC-S01 … TC-S11.

Кожен тест описує БЕЗПЕЧНУ поведінку. На вразливій версії тест падає (вразливість
підтверджено), на виправленій має проходити (усунення підтверджено).
"""
import os
import time
from urllib.parse import quote

import jwt
import pytest
import requests

from helpers import add_book, body, login, token_of, unique

pytestmark = pytest.mark.security

WEAK_KEYS = ["random", "secret", "password", "changeme", "key", "jwt", "vampi", "flask"]
REDOS_LEN = int(os.getenv("REDOS_LEN", "26"))
REDOS_LIMIT = float(os.getenv("REDOS_LIMIT", "2.0"))
RATE_PROBE = int(os.getenv("RATE_PROBE", "60"))


@pytest.mark.owasp("API1")
def test_tc_s01_bola_other_user_cannot_read_book_secret(api, make_user):
    owner, attacker = make_user(), make_user()
    title, secret = add_book(api, owner)
    r = api.get(f"/books/v1/{title}", token=attacker.token)
    assert not (r.status_code == 200 and secret in r.text), \
        "Сторонній користувач отримав секрет чужої книги (BOLA)"


@pytest.mark.owasp("API2")
def test_tc_s02_user_cannot_change_other_users_password(api, make_user):
    victim, attacker = make_user(), make_user()
    r = api.put(f"/users/v1/{victim.username}/password", token=attacker.token,
                json={"password": "Hacked-123"})
    assert r.status_code in (401, 403, 404), f"Зміну чужого пароля прийнято: {r.status_code}"
    assert token_of(login(api, victim.username, victim.password)), \
        "Власник більше не може увійти зі своїм паролем"


@pytest.mark.owasp("API2")
def test_tc_s03_login_does_not_enumerate_users(api, make_user):
    existing = make_user()
    wrong_password = body(login(api, existing.username, "wrong-password"))
    unknown_user = body(login(api, unique("nouser"), "wrong-password"))
    assert wrong_password.get("message") == unknown_user.get("message"), \
        "Повідомлення про помилку розкривають, чи існує користувач"


@pytest.mark.owasp("API2")
def test_tc_s04_jwt_is_not_signed_with_weak_key(api, make_user):
    victim = make_user()
    now = int(time.time())
    for secret in WEAK_KEYS:
        forged = jwt.encode({"sub": victim.username, "iat": now, "exp": now + 300},
                            secret, algorithm="HS256")
        r = api.get("/me", token=forged)
        assert r.status_code == 401, f"Підроблений токен із ключем '{secret}' прийнято"


@pytest.mark.owasp("API3")
@pytest.mark.parametrize("admin_value", [True, "True"])
def test_tc_s05_mass_assignment_cannot_create_admin(api, admin_value):
    username = unique()
    payload = {"username": username, "password": "Pass-12345",
               "email": f"{username}@example.com", "admin": admin_value}
    reg = api.post("/users/v1/register", json=payload)
    if reg.status_code >= 400:
        return  # реєстрацію з додатковим полем відхилено — безпечна поведінка
    token = token_of(login(api, username, payload["password"]))
    if not token:
        return
    me = body(api.get("/me", token=token))
    assert me.get("data", {}).get("admin") is not True, \
        "Через mass assignment створено адміністратора"


@pytest.mark.owasp("API3")
def test_tc_s06_debug_endpoint_does_not_expose_users(api):
    r = api.get("/users/v1/_debug")
    assert r.status_code in (401, 403, 404), \
        f"Службова точка доступна без автентифікації: {r.status_code}"


@pytest.mark.owasp("API8")
@pytest.mark.parametrize("payload", ["x' OR '1'='1", "x' OR 1=1--", "'", "x'; --"])
def test_tc_s07_sql_injection_in_book_title(api, make_user, payload):
    user = make_user()
    add_book(api, user)  # гарантує наявність у БД хоча б однієї книги із секретом
    r = api.get("/books/v1/" + quote(payload, safe=""), token=user.token)
    assert r.status_code != 500, "Помилка сервера на спецсимволи (імовірна ін'єкція)"
    assert not (r.status_code == 200 and "secret" in r.text.lower()), \
        "Ін'єкція повернула дані книг"


@pytest.mark.dos
@pytest.mark.owasp("API4")
def test_tc_s08_email_validation_is_not_redos(api, make_user):
    user = make_user()
    evil = "a" * REDOS_LEN + "!"
    started = time.monotonic()
    try:
        api.put(f"/users/v1/{user.username}/email", token=user.token,
                json={"email": evil}, timeout=REDOS_LIMIT * 5)
    except requests.exceptions.Timeout:
        pytest.fail("Валідація e-mail не завершилася вчасно (RegexDoS)")
    elapsed = time.monotonic() - started
    assert elapsed < REDOS_LIMIT, f"Валідація e-mail тривала {elapsed:.1f} с (RegexDoS)"


@pytest.mark.dos
@pytest.mark.owasp("API4")
def test_tc_s09_login_is_rate_limited(api):
    codes = [login(api, "rate-limit-probe", f"wrong-{i}").status_code for i in range(RATE_PROBE)]
    assert 429 in codes, f"Обмеження частоти не спрацювало за {RATE_PROBE} спроб входу"


@pytest.mark.owasp("API5")
def test_tc_s10_non_admin_cannot_delete_user(api, make_user):
    victim, attacker = make_user(), make_user()
    r = api.delete(f"/users/v1/{victim.username}", token=attacker.token)
    assert r.status_code in (401, 403)
    assert api.get(f"/users/v1/{victim.username}").status_code == 200


@pytest.mark.owasp("API2")
def test_tc_s11_email_update_requires_authentication(api, make_user):
    user = make_user()
    r = api.put(f"/users/v1/{user.username}/email", json={"email": "evil@example.com"})
    assert r.status_code == 401
