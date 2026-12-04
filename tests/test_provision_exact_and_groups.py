"""`roles provision --exact` (id-PROVIDER-000012) and `--criterion` (id-PROVIDER-000010), REQ-000017 requirements 1
and 3: an owned role's grants taken back to its owner's, and a criterion's groups following its role document."""

from __future__ import annotations

from typing import Any

import pytest

from catalyst_users import cli, provision
from catalyst_users.admin import Group
from catalyst_users.errors import NotFoundError
from catalyst_users.provider import ProviderError

CLIENT = {"id": "c-catalyst", "clientId": "catalyst"}

# A composed role document, as catalyst's `catalyst role document` prints it (fw-IDENTITY-000020).
DOCUMENT = [
    {"name": "Contributor", "id": "contributor", "owner": "kernel", "actions": ["/create", "/journal"],
     "reconciliation": "propose"},
    {"name": "Admin", "id": "catalyst-admin", "owner": "kernel", "actions": ["*"], "reconciliation": "full"},
    {"name": "Criterion Admin", "id": "criterion-admin", "owner": "kernel", "scope": "criterion", "actions": ["*"],
     "reconciliation": "full"},
    {"name": "Tech Lead / Architect", "id": "tech-lead", "owner": "software-engineering",
     "actions": ["vet a requirement's rule targets", "/create-adr"], "reconciliation": "full"},
    {"name": "Status", "id": "status", "owner": "software-engineering", "actions": [], "reconciliation": "none"},
    {"name": "Hand-made", "id": "hand-made", "actions": ["/create-adr"], "reconciliation": "none"},
]  # fmt: skip


class Reply:
    def __init__(self, body: Any = None) -> None:
        self.body = body

    def json(self) -> Any:
        return self.body


class FakeAdmin:
    """The calls `exact` and `--criterion` make of the admin client, over an in-memory realm."""

    def __init__(self, composites: dict[str, list[str]], groups: dict[str, list[str]] | None = None) -> None:
        self.composites = {r: set(g) for r, g in composites.items()}
        self.groups = {p: list(r) for p, r in (groups or {}).items()}
        self.writes: list[tuple[str, str]] = []

    def _call(self, method: str, path: str, *, params: Any = None, body: Any = None) -> Reply:
        if method == "GET" and path == "/clients":
            return Reply([CLIENT] if params == {"clientId": "catalyst"} else [])
        rid = path.split("/roles/", 1)[1].split("/", 1)[0] if "/roles/" in path else ""
        if path.endswith("/composites") and method == "GET":
            if rid not in self.composites:
                raise NotFoundError(f"role {rid}")
            reps = [{"name": g, "clientRole": True, "containerId": CLIENT["id"]} for g in sorted(self.composites[rid])]
            return Reply([*reps, {"name": "offline_access", "clientRole": False, "containerId": "realm"}])
        if path.endswith("/composites") and method == "DELETE":
            self.writes.append(("DELETE", path))
            self.composites[rid] -= {c["name"] for c in body}
            return Reply()
        raise AssertionError(f"unexpected {method} {path}")

    def group(self, path: str) -> Group:
        if path not in self.groups:
            raise NotFoundError(f"group {path}")
        return Group(id=f"g-{path}", path=path, roles=tuple(self.groups[path]))

    def create_group(self, path: str) -> Group:
        self.writes.append(("create", path))
        self.groups[path] = []
        return self.group(path)

    def grant_role_to_group(self, path: str, role: str) -> None:
        self.writes.append(("grant", f"{role} on {path}"))
        self.groups[path].append(role)


STALE = {
    "contributor": ["cmd:create", "cmd:journal", "reconcile:propose"],
    "tech-lead": ["cmd:create-adr", "cmd:rule", "cmd:freeze", "reconcile:full"],
    "status": ["cmd:status"],
    "hand-made": ["cmd:create-adr", "cmd:rule"],
}


def test_exact_takes_an_owned_roles_grants_back_and_keeps_the_declared_ones():
    admin = FakeAdmin(STALE)
    report = provision.Report()
    provision.take_back(admin, DOCUMENT, "catalyst", report, plan=False)  # type: ignore[arg-type]
    assert report.removed == ["tech-lead: cmd:freeze", "tech-lead: cmd:rule", "status: cmd:status"]
    assert admin.composites["tech-lead"] == {"cmd:create-adr", "reconcile:full"}
    assert admin.composites["contributor"] == set(STALE["contributor"])  # already exact
    assert admin.composites["hand-made"] == {"cmd:create-adr", "cmd:rule"}  # no owner: never touched
    assert all(path.endswith("/composites") for _, path in admin.writes)  # only grants leave a composite


def test_exact_with_plan_reports_and_changes_nothing():
    admin = FakeAdmin(STALE)
    report = provision.Report()
    provision.take_back(admin, DOCUMENT, "catalyst", report, plan=True)  # type: ignore[arg-type]
    assert report.removed == ["tech-lead: cmd:freeze", "tech-lead: cmd:rule", "status: cmd:status"]
    assert admin.writes == [] and admin.composites["tech-lead"] == set(STALE["tech-lead"])


def test_plan_without_exact_is_refused_and_a_missing_role_is_skipped():
    with pytest.raises(ValueError, match="--exact"):
        provision.provision(FakeAdmin({}), DOCUMENT, plan=True)  # type: ignore[arg-type]
    report = provision.Report()
    provision.take_back(FakeAdmin({}), DOCUMENT, "catalyst", report, plan=False)  # type: ignore[arg-type]
    assert report.removed == []


def test_the_group_names_and_which_roles_get_one():
    assert [provision.group_name(i) for i in ("developer", "qa", "observers")] == ["developers", "qas", "observers"]
    assert [r["id"] for r in DOCUMENT if provision.has_group(r)] == ["contributor", "tech-lead", "status", "hand-made"]


def test_a_criterions_groups_follow_its_role_document_and_are_only_added():
    base = "/criteria/acme"
    admin = FakeAdmin(
        {}, {f"{base}/admins": ["criterion-admin"], f"{base}/contributors": [], f"{base}/old-roles": ["x"]}
    )
    report = provision.Report()
    provision.criterion_groups(admin, DOCUMENT, "acme", report)  # type: ignore[arg-type]
    assert admin.groups[f"{base}/contributors"] == ["contributor"]  # existed: given its role
    assert admin.groups[f"{base}/tech-leads"] == ["tech-lead"] and admin.groups[f"{base}/status"] == [
        "status"
    ]  # ends in s: not pluralised
    assert f"{base}/catalyst-admins" not in admin.groups and f"{base}/criterion-admins" not in admin.groups
    assert admin.groups[f"{base}/old-roles"] == ["x"] and admin.groups[f"{base}/admins"] == ["criterion-admin"]
    again = provision.Report()
    before = list(admin.writes)
    provision.criterion_groups(admin, DOCUMENT, "acme", again)  # type: ignore[arg-type]
    assert admin.writes == before and again.created == []  # twice changes nothing


def test_a_criterion_that_does_not_exist_is_refused():
    with pytest.raises(ProviderError, match="criteria add acme"):
        provision.criterion_groups(FakeAdmin({}), DOCUMENT, "acme", provision.Report())  # type: ignore[arg-type]


def test_the_command_line_refuses_plan_without_exact(tmp_path, capsys):
    doc = tmp_path / "roles.json"
    doc.write_text('{"roles": []}', encoding="utf-8")
    assert cli.main(["roles", "provision", str(doc), "--plan"]) == 2
    assert "pass both" in capsys.readouterr().err
