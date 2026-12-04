"""`catalyst-users deploy bundle DIR` (id-PROVIDER-000011, REQ-000017 requirement 2): the server's deploy kit, its
`.env` and secrets, and the steps, without reaching any host."""

from __future__ import annotations

import socket
import stat
from pathlib import Path

import pytest

from catalyst_users import bundle, cli

ROOT = Path(__file__).resolve().parents[1]
ANSWERS = bundle.Answers(
    hostname="https://id.example.com",
    admin="ada",
    admin_email="ada@example.com",
    admin_first_name="Ada",
    admin_last_name="Lovelace",
    criteria=("catalyst", "catalyst-ui"),
)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any connection fails the test: the bundle never reaches a host."""

    def refuse(*args, **kwargs):
        raise AssertionError("the bundle opened a network connection")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_the_bundle_holds_the_kit_the_build_context_and_an_env_with_no_secret(tmp_path):
    made = bundle.write(tmp_path / "b", ANSWERS)
    root = made.root
    for name in (
        "pyproject.toml",
        "uv.lock",
        "README.md",
        "src/catalyst_users/bundle.py",
        "keycloak/realm-catalyst.json",
    ):
        assert (root / name).is_file(), name  # what deploy/Dockerfile copies, from `context: ..`
    for name in bundle.KIT:
        assert (root / "deploy" / name).read_bytes() == (ROOT / "deploy" / name).read_bytes()
    assert not (root / "keycloak" / "realm-catalyst-tests.json").exists()  # the integration tests' only
    assert not list(root.rglob("__pycache__"))
    env = (root / "deploy" / ".env").read_text(encoding="utf-8")
    assert "KC_HOSTNAME=https://id.example.com" in env and "CATALYST_ADMIN=ada" in env
    assert 'CATALYST_CRITERIA="catalyst catalyst-ui"' in env and 'CATALYST_ADMIN_LAST_NAME="Lovelace"' in env
    keys = {line.split("=", 1)[0] for line in env.splitlines() if "=" in line and not line.startswith("#")}
    assert keys == {line.split("=", 1)[0] for line in (ROOT / "deploy" / ".env.example").read_text().splitlines()
                    if "=" in line and not line.startswith("#")}  # fmt: skip
    for name in bundle.SECRETS:
        assert (root / "deploy" / "secrets" / name).read_text().strip() not in env


def test_the_secrets_are_0600_in_0700_and_a_second_run_keeps_them(tmp_path):
    first = bundle.write(tmp_path / "b", ANSWERS)
    vault = first.root / "deploy" / "secrets"
    assert mode(first.root) == 0o700 and mode(vault) == 0o700
    assert [mode(vault / n) for n in bundle.SECRETS] == [0o600] * 3
    assert first.written == [f"deploy/secrets/{n}" for n in bundle.SECRETS] and first.kept == []
    before = {n: (vault / n).read_text() for n in bundle.SECRETS}
    assert len(set(before.values())) == 3 and all(len(v.strip()) >= 32 for v in before.values())
    again = bundle.write(tmp_path / "b", ANSWERS)
    assert again.written == [] and again.kept == first.written
    assert {n: (vault / n).read_text() for n in bundle.SECRETS} == before


def test_the_steps_are_the_readmes_in_order_with_the_proxy_and_no_secret(tmp_path):
    made = bundle.write(tmp_path / "b", ANSWERS)
    steps = made.steps()
    readme = (ROOT / "deploy" / "README.md").read_text(encoding="utf-8")
    for command in ("docker compose up -d --wait keycloak", "docker compose run --rm provision"):
        assert command in readme and command in steps
    assert steps.index("up -d --wait keycloak") < steps.index("run --rm provision") < steps.index("reverse proxy")
    assert "terminates TLS" in steps and "X-Forwarded" in steps
    for name in bundle.SECRETS:
        assert (made.root / "deploy" / "secrets" / name).read_text().strip() not in steps


def test_wrong_answers_are_refused_and_nothing_is_written(tmp_path):
    wrong = bundle.Answers(
        hostname="http://id.example.com",
        admin="ada smith",
        admin_email="ada",
        admin_first_name="Ada",
        admin_last_name='Love"lace',
        criteria=("../etc",),
    )
    with pytest.raises(bundle.BundleError) as err:
        bundle.write(tmp_path / "b", wrong)
    said = str(err.value)
    for flag in ("--hostname", "--admin ", "--admin-email", "--admin-last-name", "--criterion"):
        assert flag in said
    assert not (tmp_path / "b").exists()


def test_the_command_line_prints_the_steps_and_never_a_secret(tmp_path, capsys):
    argv = ["deploy", "bundle", str(tmp_path / "b"), "--hostname", "https://id.example.com", "--admin", "ada",
            "--admin-email", "ada@example.com", "--admin-first-name", "Ada", "--admin-last-name", "Lovelace",
            "--criterion", "catalyst"]  # fmt: skip
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    assert "written deploy/secrets/catalyst_admin_password" in out and "docker compose run --rm provision" in out
    for name in bundle.SECRETS:
        assert (tmp_path / "b" / "deploy" / "secrets" / name).read_text().strip() not in out
    assert cli.main([*argv[:4], "http://id.example.com", *argv[5:]]) == 2
    assert "--hostname must be https" in capsys.readouterr().err
