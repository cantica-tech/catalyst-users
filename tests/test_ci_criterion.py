"""The steps of `.github/workflows/ci.yml` that find the criterion to clone: their inline Python, run on a
`catalyst.toml` in each layout (env-QUALITY-000003)."""

import re
import subprocess
import sys
from pathlib import Path

import pytest

WORKFLOW = Path(__file__).parents[1] / ".github" / "workflows" / "ci.yml"
SNIPPETS = re.findall(r"read -r name url branch < <\(python3 -c '\n(.*?)'\)\n", WORKFLOW.read_text("utf-8"), re.S)
URL = "git@example.com:acme/app-criterion.git"


def test_each_clone_step_is_covered():
    assert len(SNIPPETS) == WORKFLOW.read_text("utf-8").count("read -r name url branch") == 2


@pytest.mark.parametrize("snippet", SNIPPETS, ids=["trace", "gate"])
@pytest.mark.parametrize(
    ("toml", "branch"),
    [
        (f'project_name = "app"\ncatalyst_repo_url = "{URL}"\ncriterion_branch = "shared"\n', "shared"),
        (f'[project]\nname = "app"\n[criterion]\nurl = "{URL}"\nbranch = "shared"\n', "shared"),
        (f'project_name = "app"\ncatalyst_repo_url = "{URL}"\n', "criterion"),
        (f'[project]\nname = "app"\n[criterion]\nurl = "{URL}"\n', "criterion"),
    ],
    ids=["flat", "sections", "flat, no branch", "sections, no branch"],
)
def test_the_criterion_is_found_in_both_layouts(tmp_path, snippet, toml, branch):
    (tmp_path / "catalyst.toml").write_text(toml)
    code = re.sub(r"^ {10}", "", snippet, flags=re.M)
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, text=True, check=True)
    assert done.stdout.split() == ["app", URL, branch]
