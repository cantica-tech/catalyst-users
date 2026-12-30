"""Integration tests run against the compose Keycloak only when CATALYST_USERS_IT=1
(env-QUALITY-000002); start it with `docker compose up -d`."""

from __future__ import annotations

import contextlib
import html
import http.cookiejar
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

import pytest

from catalyst_users.admin import KeycloakAdmin
from catalyst_users.config import Settings
from catalyst_users.oidc import DeviceCode

KEYCLOAK = Path(__file__).resolve().parents[2] / "keycloak"
# The integration tests' own client (catalyst-tests: a password grant for test people), never in the dev realm file.
TEST_REALM_FILE = KEYCLOAK / "realm-catalyst-tests.json"

SERVER = os.environ.get("CATALYST_USERS_IT_SERVER", "http://127.0.0.1:8080")
DEV_PASSWORD = "dev-only-{}-password"  # the test people's (PEOPLE, below)


def pytest_collection_modifyitems(config, items):
    if os.environ.get("CATALYST_USERS_IT") == "1":
        return
    skip = pytest.mark.skip(reason="integration tests: set CATALYST_USERS_IT=1 with `docker compose up -d`")
    for item in items:
        if "integration" in item.nodeid:
            item.add_marker(skip)


# The integration tests' people: development-only, created through the bootstrap admin, never in the realm file
# (id-PROVIDER-000007, env-LOCAL-000001).
PEOPLE = {
    "alice": ("Alice", "Developer", "/cantica-tech/catalyst/developers"),
    "bob": ("Bob", "Maintainer", "/cantica-tech/catalyst/maintainers"),
    "ada": ("Ada", "Stakeholder", "/cantica-tech"),
}


def _admin_call(method: str, path: str, body: object = None, realm: str = "/catalyst", timeout: float = 10) -> Any:
    req = urllib.request.Request(  # noqa: S310 - loopback test server
        f"{SERVER}/admin/realms{realm}{path}",
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {bootstrap_token()}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        raw = resp.read()
    return json.loads(raw) if raw else None


@pytest.fixture(scope="session")
def dev_people() -> Iterator[None]:
    """Each test person, with their password and group, and the tests' client, created when the realm lacks them (the
    compose realm's tests ask for it; the onboarding tests bring a Keycloak of their own). What this run created is
    deleted when it ends, whatever failed; a person or client the realm already had is kept."""
    if os.environ.get("CATALYST_USERS_IT") != "1":
        yield
        return
    people: list[str] = []  # each noted before it is created, so a failure halfway leaves none behind
    clients = [c["clientId"] for c in declared_test_clients() if not _find_client(c["clientId"])]
    try:
        ensure_test_clients()
        for username, (first, last, group) in PEOPLE.items():
            found = _find_user(username)
            if not found:
                people.append(username)
                rep = {"username": username, "enabled": True, "emailVerified": True, "firstName": first}
                _admin_call("POST", "/users", {**rep, "lastName": last, "email": f"{username}@example.com"})
                found = _find_user(username)
            user = found[0]["id"]
            reset = {"type": "password", "value": DEV_PASSWORD.format(username), "temporary": False}
            _admin_call("PUT", f"/users/{user}/reset-password", reset)
            target = _admin_call("GET", "/group-by-path/" + group.strip("/"))
            _admin_call("PUT", f"/users/{user}/groups/{target['id']}")
        yield
    finally:
        remove_from_realm(users=people, clients=clients)


def _find_user(username: str) -> list[dict[str, Any]]:
    """The user of exactly this username, or nothing."""
    return _admin_call("GET", f"/users?username={username}&exact=true")


def _find_client(client_id: str) -> list[dict[str, Any]]:
    """The client of exactly this client ID, or nothing."""
    return _admin_call("GET", f"/clients?clientId={client_id}")


def remove_from_realm(users: Iterable[str] = (), groups: Iterable[str] = (), clients: Iterable[str] = ()) -> None:
    """Delete what a test created: users, top-level groups (their subgroups go with them) and clients, by name; one the
    realm lacks is passed over. Only the tests delete a person: catalyst-users offers no way to (id-DIR-000002)."""
    for username in users:
        for user in _find_user(username):
            _admin_call("DELETE", f"/users/{user['id']}")
    for name in groups:
        for group in _admin_call("GET", f"/groups?search={name}&exact=true"):
            _admin_call("DELETE", f"/groups/{group['id']}")
    for client_id in clients:
        for client in _find_client(client_id):
            _admin_call("DELETE", f"/clients/{client['id']}")


@contextlib.contextmanager
def throwaway_realm(prefix: str) -> Iterator[str]:
    """A realm of its own, by name, for a test that changes roles or grants: the dev realm's definition with the tests'
    client and people in it, deleted afterwards."""
    definition = json.loads((KEYCLOAK / "realm-catalyst.json").read_text())
    realm = f"{prefix}-{secrets.token_hex(4)}"
    people = [
        {
            "username": username,
            "enabled": True,
            "emailVerified": True,
            "firstName": first,
            "lastName": last,
            "email": f"{username}@example.com",
            "credentials": [{"type": "password", "value": DEV_PASSWORD.format(username), "temporary": False}],
            "groups": [group],
        }
        for username, (first, last, group) in PEOPLE.items()
    ]
    clients = [*definition["clients"], *declared_test_clients()]
    body = {**definition, "realm": realm, "clients": clients, "users": people}
    try:
        _admin_call("POST", "", body, realm="", timeout=60)
        yield realm
    finally:
        delete_realm(realm)


def delete_realm(realm: str, patience: float = 30) -> None:
    """Delete a test's own realm. One the server lacks may still be being created, when the request that asked for it
    timed out on a busy machine: it is waited for, `patience` seconds at most, so it is not left behind."""
    deadline = time.monotonic() + patience
    while True:
        try:
            _admin_call("DELETE", "", realm=f"/{realm}", timeout=60)
            return
        except urllib.error.HTTPError as err:
            if err.code != 404:
                raise
        if time.monotonic() >= deadline:
            return  # never created
        time.sleep(1)


def declared_test_clients() -> list[dict[str, Any]]:
    """The clients the test realm file declares."""
    sys.path.insert(0, str(KEYCLOAK))  # the scripts import each other as siblings
    import sync_clients

    return sync_clients.declared_clients(json.loads(TEST_REALM_FILE.read_text()), TEST_REALM_FILE.name)


def ensure_test_clients() -> list[str]:
    """The test realm file's clients, added to the realm when it lacks them (as keycloak/sync_clients.py adds them),
    through the master admin: the dev realm file carries none of them."""
    declared = declared_test_clients()  # puts keycloak/ on the path
    import sync_clients

    token = bootstrap_token()
    admin = KeycloakAdmin(Settings(server_url=SERVER, realm="catalyst"), lambda: token)
    return [added for client in declared for added in sync_clients.sync_client(admin, client)]


def api_secret() -> str:
    """catalyst-api's secret, which Keycloak generated: the realm file holds none."""
    client = _admin_call("GET", "/clients?clientId=catalyst-api")[0]["id"]
    return _admin_call("GET", f"/clients/{client}/client-secret")["value"]


@pytest.fixture
def settings() -> Settings:
    return Settings(server_url=SERVER, api_client_secret=api_secret())


def password_token(username: str, client_id: str = "catalyst-tests", realm: str = "catalyst") -> str:
    """A real access token through the dev-only password-grant client."""
    form = {
        "grant_type": "password",
        "client_id": client_id,
        "username": username,
        "password": DEV_PASSWORD.format(username),
        "scope": "openid",
    }
    url = f"{SERVER}/realms/{realm}/protocol/openid-connect/token"
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode())  # noqa: S310 - loopback test server
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
        return json.load(resp)["access_token"]


def master_admin() -> tuple[str, str]:
    """An admin of realm `master`, who administers every realm (env-LOCAL-000002): compose.yaml's bootstrap admin, or
    the one a persistent dev Keycloak keeps instead, named by CATALYST_USERS_IT_ADMIN with a command printing their
    password in CATALYST_USERS_IT_ADMIN_PASSWORD_COMMAND (run without a shell; the password is never shown)."""
    from catalyst_users.provider import secret_from_command

    command = os.environ.get("CATALYST_USERS_IT_ADMIN_PASSWORD_COMMAND")
    password = secret_from_command(command, "the master admin's password command") if command else None
    return os.environ.get("CATALYST_USERS_IT_ADMIN", "admin"), password or "dev-only-admin-password"


def bootstrap_token() -> str:
    """The master admin's access token (`master_admin`)."""
    username, password = master_admin()
    form = {"grant_type": "password", "client_id": "admin-cli", "username": username, "password": password}
    url = f"{SERVER}/realms/master/protocol/openid-connect/token"
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode())  # noqa: S310 - loopback test server
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
        return json.load(resp)["access_token"]


def approve_device(code: DeviceCode, username: str, password: str | None = None) -> None:
    """What a person does in the browser: open the link, sign in (with a test person's password unless given), grant
    access."""
    policy = http.cookiejar.DefaultCookiePolicy()
    # browsers treat loopback http as secure; urllib does not
    policy.secure_protocols = ("https", "wss", "http")  # pyright: ignore[reportAttributeAccessIssue]
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar(policy)))

    def form_action(page: str, form_id: str | None = None) -> str:
        pattern = rf'<form[^>]*id="{form_id}"[^>]*action="([^"]+)"' if form_id else r'<form[^>]*action="([^"]+)"'
        found = re.search(pattern, page)
        assert found, f"no form in the page ({form_id or 'any'})"
        return urllib.parse.urljoin(link, html.unescape(found.group(1)))

    link = code.verification_uri_complete or code.verification_uri
    page = opener.open(link, timeout=10).read().decode()
    credentials = {"username": username, "password": password or DEV_PASSWORD.format(username)}
    page = opener.open(form_action(page, "kc-form-login"), urllib.parse.urlencode(credentials).encode()).read().decode()
    hidden = dict(re.findall(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"', page))
    opener.open(form_action(page), urllib.parse.urlencode({**hidden, "accept": "Yes"}).encode()).read()
