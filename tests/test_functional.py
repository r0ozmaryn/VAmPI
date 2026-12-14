"""Функціональні тести (димові та регресійні): TC-F01 … TC-F12.

Перевіряють, що легітимні сценарії працюють. Після виправлення вразливостей
цей набір має проходити повністю, що підтверджує відсутність регресій.
"""
import os

import pytest

from helpers import add_book, body, login, token_of, unique

pytestmark = pytest.mark.functional


def test_tc_f01_home_returns_banner(api):
    r = api.get("/")
    assert r.status_code == 200
    assert "message" in body(r)


def test_tc_f02_users_list_has_basic_info_only(api):
    r = api.get("/users/v1")
    assert r.status_code == 200
    users = body(r).get("users", [])
    assert users, "Список користувачів порожній"
    for u in users:
        assert {"username", "email"} <= set(u)
        assert "password" not in u


def test_tc_f03_register_and_login_returns_token(make_user):
    user = make_user()
    assert user.token


def test_tc_f04_login_with_wrong_password_is_rejected(api, make_user):
    user = make_user()
    r = login(api, user.username, "definitely-wrong")
    assert r.status_code in (200, 400, 401)
    assert "auth_token" not in r.json()
    assert not token_of(r)


def test_tc_f05_owner_can_add_and_read_own_book(api, make_user):
    user = make_user()
    title, secret = add_book(api, user)
    r = api.get(f"/books/v1/{title}", token=user.token)
    assert r.status_code == 200
    assert secret in r.text


def test_tc_f06_books_list_contains_new_book(api, make_user):
    user = make_user()
    title, _ = add_book(api, user)
    r = api.get("/books/v1")
    assert r.status_code == 200
    assert title in [b["book_title"] for b in body(r).get("Books", [])]


def test_tc_f07_owner_can_update_own_email(api, make_user):
    user = make_user()
    new_email = f"{unique('new')}@example.com"
    r = api.put(f"/users/v1/{user.username}/email", token=user.token, json={"email": new_email})
    assert r.status_code in (200, 204)
    assert body(api.get(f"/users/v1/{user.username}")).get("email") == new_email


def test_tc_f08_book_creation_requires_token(api):
    r = api.post("/books/v1", json={"book_title": unique("book"), "secret": "x"})
    assert r.status_code == 401


def test_tc_f09_me_returns_current_user(api, make_user):
    user = make_user()
    r = api.get("/me", token=user.token)
    assert r.status_code == 200
    assert body(r)["data"]["username"] == user.username


def test_tc_f10_owner_can_change_own_password(api, make_user):
    user = make_user()
    new_password = "New-" + unique()
    r = api.put(f"/users/v1/{user.username}/password", token=user.token,
                json={"password": new_password})
    assert r.status_code in (200, 204)
    assert token_of(login(api, user.username, new_password))


def test_tc_f11_unknown_user_returns_404(api):
    r = api.get(f"/users/v1/{unique('missing')}")
    assert r.status_code == 404


def test_tc_f12_admin_can_delete_user(api, make_user):
    admin_name = os.getenv("VAMPI_ADMIN_USER", "admin")
    admin_pass = os.getenv("VAMPI_ADMIN_PASSWORD", "pass1")
    admin_token = token_of(login(api, admin_name, admin_pass))
    if not admin_token:
        pytest.skip("Не вдалося увійти як адміністратор (задайте VAMPI_ADMIN_USER/PASSWORD)")
    victim = make_user()
    r = api.delete(f"/users/v1/{victim.username}", token=admin_token)
    assert r.status_code == 200
    assert api.get(f"/users/v1/{victim.username}").status_code == 404
