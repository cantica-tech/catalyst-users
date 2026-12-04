"""`catalyst-users deploy bundle DIR` (id-PROVIDER-000011, REQ-000017 requirement 2): a server provider's deploy kit,
generated, never set up by reaching the host.

The bundle is a directory to copy to the host and run there, as `deploy/README.md` describes:

- the provisioning image's build context: `pyproject.toml`, `uv.lock`, `README.md`, `src/` and `keycloak/` (without the
  integration tests' realm file), as the `catalyst-users` checkout this runs from has them;
- `deploy/`: `compose.yaml`, `Dockerfile`, `provision.sh`, `make-secrets.sh`, `README.md`, `.env.example`, and a
  `.env` written from the answers (the public hostname, the catalyst admin, the criteria). No secret is a setting;
- `deploy/secrets/`: the three files `compose.yaml` mounts, each a generated password on one line, `0600` in a `0700`
  directory, as `make-secrets.sh` writes them. A secret file already there is kept, never overwritten.

The bundle directory is `0700`. Nothing here opens a network connection, and no secret is printed: the steps say
where the catalyst admin's password is.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
from dataclasses import dataclass, field
from pathlib import Path

SECRETS = ("kc_db_password", "kc_admin_password", "catalyst_admin_password")
KIT = ("compose.yaml", "Dockerfile", "provision.sh", "make-secrets.sh", "README.md", ".env.example")
CONTEXT_FILES = ("pyproject.toml", "uv.lock", "README.md")
CONTEXT_DIRS = ("src", "keycloak")
# Never shipped: the integration tests' realm file, caches and the local settings and secrets of the source checkout.
SKIPPED = {"realm-catalyst-tests.json", "__pycache__", ".env", "secrets"}
KEYCLOAK_VERSION = "26.4.0"
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class BundleError(ValueError):
    """An answer the bundle refuses, or a source it cannot copy from."""


@dataclass(frozen=True)
class Answers:
    """What the bundle asks: the URL users reach Keycloak at (behind the reverse proxy), catalyst's first admin, and
    the criteria to create (catalyst deployments' project names)."""

    hostname: str
    admin: str
    admin_email: str
    admin_first_name: str
    admin_last_name: str
    criteria: tuple[str, ...] = ()
    keycloak_version: str = KEYCLOAK_VERSION

    def problems(self) -> list[str]:
        """Each answer the bundle refuses, one line each."""
        out = []
        if not re.match(r"^https://[A-Za-z0-9.-]+(:\d+)?$", self.hostname):
            out.append(
                f"--hostname must be https://<host>[:port] (the reverse proxy terminates TLS): {self.hostname!r}"
            )
        if not NAME.match(self.admin):
            out.append(f"--admin is not a username: {self.admin!r}")
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", self.admin_email):
            out.append(f"--admin-email is not an email address: {self.admin_email!r}")
        for label, value in (
            ("--admin-first-name", self.admin_first_name),
            ("--admin-last-name", self.admin_last_name),
        ):
            if not value.strip() or any(c in value for c in "\n\r\"'$`\\"):
                out.append(f"{label} must be a plain name: {value!r}")
        out += [f"--criterion is not a project name: {c!r}" for c in self.criteria if not NAME.match(c)]
        if not re.match(r"^\d+\.\d+\.\d+$", self.keycloak_version):
            out.append(f"--keycloak-version must be X.Y.Z: {self.keycloak_version!r}")
        return out

    def env(self) -> str:
        """`deploy/.env`, as `.env.example` lays it out, filled from the answers. No secret."""
        return (
            "# Written by `catalyst-users deploy bundle` (id-PROVIDER-000011). No secret belongs here: those are files\n"
            "# in deploy/secrets/.\n\n"
            "# The URL users and catalyst reach Keycloak at, behind your TLS-terminating reverse proxy.\n"
            f"KC_HOSTNAME={self.hostname}\n"
            f"KEYCLOAK_VERSION={self.keycloak_version}\n"
            "KC_HTTP_PORT=8080\n"
            "KC_MANAGEMENT_PORT=9000\n"
            "KC_BOOTSTRAP_ADMIN_USERNAME=admin\n\n"
            "# catalyst's first admin: the realm's catalyst-admin and the provisioning container's system account.\n"
            f"CATALYST_ADMIN={self.admin}\n"
            f"CATALYST_ADMIN_EMAIL={self.admin_email}\n"
            f'CATALYST_ADMIN_FIRST_NAME="{self.admin_first_name}"\n'
            f'CATALYST_ADMIN_LAST_NAME="{self.admin_last_name}"\n\n'
            "# The criteria to create, space-separated: catalyst deployments' project names.\n"
            f'CATALYST_CRITERIA="{" ".join(self.criteria)}"\n'
        )


@dataclass
class Bundle:
    """What `write` did: the bundle's directory, the secret files it wrote and those it kept."""

    root: Path
    written: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)

    def steps(self) -> str:
        """The steps to run on the host, `deploy/README.md`'s, the reverse proxy and TLS included. No secret."""
        return f"""The bundle is in {self.root}. Copy it to the host (it holds secrets: keep it 0700), then there:

  cd deploy
  docker compose up -d --wait keycloak        # Postgres, then Keycloak; waits for /health/ready
  docker compose run --rm provision           # creates the realm, the admin, the criteria, the roles

Put a reverse proxy in front of 127.0.0.1:8080 for KC_HOSTNAME (deploy/.env): it terminates TLS for that hostname
and sets the X-Forwarded-* headers (Keycloak runs with KC_PROXY_HEADERS=xforwarded). Keycloak's admin console is at
KC_HOSTNAME/admin/, as the bootstrap admin: restrict it at the proxy if the host is public.

The catalyst admin's password is in deploy/secrets/catalyst_admin_password: put it in their password manager, and
never in deploy/.env. deploy/README.md says what provisioning does and what comes after it."""


def source_root() -> Path:
    """The `catalyst-users` checkout this runs from: the directory above `src/catalyst_users` holding `deploy/`."""
    here = Path(__file__).resolve().parent
    root = here.parent.parent
    if here.parent.name != "src" or not (root / "deploy" / "compose.yaml").is_file():
        raise BundleError(
            "the deploy kit ships with a catalyst-users checkout: run `catalyst-users deploy bundle` from one "
            "(uv run catalyst-users …)"
        )
    return root


def _copy_tree(src: Path, dest: Path) -> None:
    for item in sorted(src.iterdir()):
        if item.name in SKIPPED:
            continue
        target = dest / item.name
        if item.is_dir():
            target.mkdir(exist_ok=True)
            _copy_tree(item, target)
        else:
            shutil.copy2(item, target)


def write(directory: Path, answers: Answers, source: Path | None = None) -> Bundle:
    """Write the bundle into `directory` (created `0700`); refuse wrong answers first, writing nothing."""
    problems = answers.problems()
    if problems:
        raise BundleError("; ".join(problems))
    src = source or source_root()
    root = directory.resolve()
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o700)
    for name in CONTEXT_FILES:
        if (src / name).is_file():
            shutil.copy2(src / name, root / name)
    for name in CONTEXT_DIRS:
        (root / name).mkdir(exist_ok=True)
        _copy_tree(src / name, root / name)
    deploy = root / "deploy"
    deploy.mkdir(exist_ok=True)
    for name in KIT:
        shutil.copy2(src / "deploy" / name, deploy / name)
    env = deploy / ".env"
    env.write_text(answers.env(), encoding="utf-8")
    env.chmod(0o600)
    vault = deploy / "secrets"
    vault.mkdir(exist_ok=True)
    vault.chmod(0o700)
    bundle = Bundle(root)
    for name in SECRETS:
        path = vault / name
        if path.exists():
            bundle.kept.append(f"deploy/secrets/{name}")
            continue
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(secrets.token_urlsafe(24) + "\n")
        bundle.written.append(f"deploy/secrets/{name}")
    return bundle
