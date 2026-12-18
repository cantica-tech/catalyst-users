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


# The roles of `catalyst role document`, as a criterion with each module installed composes them (fw-IDENTITY-000020).
KERNEL_ROLES = [
    {"name": "Contributor", "id": "contributor", "owner": "kernel", "actions": ["/create"]},
    {"name": "Rule Steward", "id": "rule-steward", "owner": "kernel", "actions": ["/rule"]},
    {"name": "Release Manager", "id": "release-manager", "owner": "kernel", "actions": ["/release"]},
    {"name": "Observer", "id": "observer", "owner": "kernel", "actions": []},
    {"name": "Admin", "id": "catalyst-admin", "owner": "kernel", "actions": ["*"]},
    {"name": "Criterion Admin", "id": "criterion-admin", "owner": "kernel", "scope": "criterion", "actions": ["*"]},
]
SE_ROLES = [
    {"name": name, "id": rid, "owner": "software-engineering", "actions": []}
    for name, rid in (
        ("Product Owner", "product-owner"),
        ("Scrum Master", "scrum-master"),
        ("Tech Lead / Architect", "tech-lead"),
        ("Developer", "developer"),
        ("QA", "qa"),
        ("Stakeholder", "stakeholder"),
    )
]
KB_ROLES = [{"name": "Knowledge Curator", "id": "knowledge-curator", "owner": "knowledge-base", "actions": []}]
KERNEL_GROUPS = {"contributors", "rule-stewards", "release-managers", "observers"}
SE_GROUPS = {"product-owners", "scrum-masters", "tech-leads", "developers", "qas", "stakeholders"}


def _role_groups(admin: FakeAdmin, name: str) -> dict[str, list[str]]:
    base = f"/criteria/{name}/"
    return {p.removeprefix(base): r for p, r in admin.groups.items() if p.startswith(base) and p != f"{base}admins"}


def test_a_software_engineering_criterion_gets_the_kernels_and_the_modules_groups():
    """FR-000034 (id-PROVIDER-000010): the kernel's four groups and the module's six, each holding its role;
    `catalyst-admin` and `criterion-admin` get none and the admins group stays as it is."""
    admin = FakeAdmin({}, {"/criteria/acme/admins": ["criterion-admin"]})
    provision.criterion_groups(admin, KERNEL_ROLES + SE_ROLES, "acme", provision.Report())  # type: ignore[arg-type]
    groups = _role_groups(admin, "acme")
    assert set(groups) == KERNEL_GROUPS | SE_GROUPS
    assert groups["rule-stewards"] == ["rule-steward"] and groups["qas"] == ["qa"]
    holder = {provision.group_name(provision.role_id(r)): provision.role_id(r) for r in KERNEL_ROLES + SE_ROLES}
    assert all(roles == [holder[group]] for group, roles in groups.items())  # each holds its own role only
    assert admin.groups["/criteria/acme/admins"] == ["criterion-admin"]


def test_a_knowledge_base_criterion_gets_the_curators_group_and_no_software_engineering_one():
    """FR-000034 (id-PROVIDER-000010): with only knowledge-base installed, the kernel's four groups and
    `knowledge-curators`, and no software-engineering group."""
    admin = FakeAdmin({}, {"/criteria/docs/admins": ["criterion-admin"]})
    provision.criterion_groups(admin, KERNEL_ROLES + KB_ROLES, "docs", provision.Report())  # type: ignore[arg-type]
    groups = _role_groups(admin, "docs")
    assert set(groups) == KERNEL_GROUPS | {"knowledge-curators"}
    assert groups["knowledge-curators"] == ["knowledge-curator"]
    assert not set(groups) & SE_GROUPS


def test_without_exact_provisioning_takes_nothing_back(monkeypatch):
    """FR-000036 (id-PROVIDER-000012): a stale grant stays unless `--exact` is asked; with it, the grant goes."""

    class Admin(FakeAdmin):
        def _call(self, method: str, path: str, *, params: Any = None, body: Any = None) -> Reply:
            if method == "POST" and path.endswith("/composites"):
                return Reply()  # adding grants: what provisioning always does
            return super()._call(method, path, params=params, body=body)

    for helper in ("ensure_client", "ensure_mapper", "_realm_role", "_client_role"):
        monkeypatch.setattr(provision, helper, lambda *args, **kwargs: CLIENT)
    admin = Admin(STALE)
    report = provision.provision(admin, DOCUMENT)  # type: ignore[arg-type]
    assert report.removed == [] and admin.writes == []
    assert admin.composites["tech-lead"] == set(STALE["tech-lead"])
    exact = provision.provision(admin, DOCUMENT, exact=True)  # type: ignore[arg-type]
    assert "tech-lead: cmd:rule" in exact.removed and "cmd:rule" not in admin.composites["tech-lead"]


def test_the_command_line_prints_each_removal(tmp_path, monkeypatch, capsys):
    """FR-000036 (id-PROVIDER-000012): each grant taken back is printed as `<role>: <grant>: not in the document`;
    with `--plan`, as what would be removed."""
    asked: list[dict[str, Any]] = []

    class Provider:
        def provision_roles(self, roles, catalyst_client, login_clients, **options):
            asked.append(options)
            return provision.Report(removed=["tech-lead: cmd:rule", "status: cmd:status"])

    monkeypatch.setattr(cli, "_provider", lambda args: Provider())
    doc = tmp_path / "roles.json"
    doc.write_text('{"roles": []}', encoding="utf-8")
    assert cli.main(["roles", "provision", str(doc), "--exact", "--plan"]) == 0
    out = capsys.readouterr().out
    assert "tech-lead: cmd:rule: not in the document, would be removed" in out
    assert "status: cmd:status: not in the document, would be removed" in out
    assert cli.main(["roles", "provision", str(doc), "--exact"]) == 0
    out = capsys.readouterr().out
    assert "tech-lead: cmd:rule: not in the document, removed" in out and "2 grant(s) removed" in out
    assert [(o["exact"], o["plan"]) for o in asked] == [(True, True), (True, False)]
