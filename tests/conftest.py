"""Фікстури pytest: підготовка стенду, фабрика користувачів, звіт про покриття точок."""
import pytest
import requests

from helpers import BASE_URL, COVERAGE_FILE, Api, body, dump_coverage, register_and_login

_state = {"vulnerable": None}


def pytest_report_header(config):
    try:
        info = requests.get(BASE_URL + "/", timeout=5).json()
        _state["vulnerable"] = info.get("vulnerable")
    except Exception:  # стенд недоступний: це буде повідомлено у фікстурі
        pass
    return f"VAmPI: {BASE_URL}, прапорець vulnerable = {_state['vulnerable']}"


@pytest.fixture(scope="session")
def api():
    return Api()


@pytest.fixture(scope="session", autouse=True)
def database(api):
    """Приводить базу даних стенда до початкового стану перед усіма тестами."""
    try:
        r = api.get("/createdb")
    except requests.exceptions.RequestException as exc:
        pytest.exit(f"Стенд VAmPI недоступний за адресою {BASE_URL}: {exc}", returncode=2)
    assert r.status_code == 200, f"/createdb повернув {r.status_code}"
    return body(r)


@pytest.fixture()
def make_user(api):
    """Фабрика: кожен виклик створює нового зареєстрованого користувача з токеном."""
    return lambda **extra: register_and_login(api, **extra)


def pytest_sessionfinish(session, exitstatus):
    dump_coverage(COVERAGE_FILE, {"base_url": BASE_URL, "vulnerable": _state["vulnerable"]})
