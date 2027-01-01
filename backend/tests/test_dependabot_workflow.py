"""Parity tests ensuring Dependabot auto-merge requires every CI workflow job."""

from __future__ import annotations

import ast
import re
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"
DEPENDABOT_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "dependabot.yml"


def _unquote_yaml_scalar(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    # Strip inline YAML comment if unquoted
    return re.sub(r"\s+#.*$", "", value).strip()


def _extract_ci_job_names(workflow_text: str) -> set[str]:
    """Extract top-level job display names under `jobs:` in a GitHub Actions workflow."""
    job_names: set[str] = set()
    in_jobs = False
    job_indent: int | None = None
    prop_indent: int | None = None
    current_job_id: str | None = None
    current_job_name: str | None = None

    def flush_current_job() -> None:
        if current_job_id is not None:
            job_names.add(current_job_name or current_job_id)

    for raw_line in workflow_text.splitlines():
        stripped = raw_line.lstrip(" ")
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(stripped)

        if not in_jobs:
            if indent == 0 and re.match(r"^jobs:\s*(?:#.*)?$", stripped):
                in_jobs = True
            continue

        if indent == 0:
            flush_current_job()
            current_job_id = None
            current_job_name = None
            break

        if job_indent is None:
            job_indent = indent

        if indent == job_indent:
            match = re.match(r"^([A-Za-z0-9_-]+):\s*(?:#.*)?$", stripped)
            if match:
                flush_current_job()
                current_job_id = match.group(1)
                current_job_name = None
                prop_indent = None
            continue

        if current_job_id is not None and indent > job_indent:
            if prop_indent is None:
                prop_indent = indent
            if indent == prop_indent and stripped.startswith("name:"):
                raw_name = stripped[len("name:") :]
                current_job_name = _unquote_yaml_scalar(raw_name)

    flush_current_job()
    return job_names


def _extract_required_ci_jobs(workflow_text: str) -> set[str]:
    """Extract `required_ci_jobs` from the inline Python script in dependabot.yml."""
    match = re.search(
        r"python3\s+-\s+<<'PY'\n(?P<script>.*?)\n[ \t]*PY(?:\n|$)",
        workflow_text,
        flags=re.DOTALL,
    )
    assert match is not None, "Could not locate inline Python script in dependabot.yml"

    script = textwrap.dedent(match.group("script"))
    tree = ast.parse(script, filename=str(DEPENDABOT_WORKFLOW_PATH))

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id == "required_ci_jobs":
                    value = ast.literal_eval(node.value)
                    assert isinstance(value, (set, list, tuple))
                    return set(value)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == "required_ci_jobs"
            and node.value is not None
        ):
            value = ast.literal_eval(node.value)
            assert isinstance(value, (set, list, tuple))
            return set(value)

    raise AssertionError("Could not find `required_ci_jobs` assignment in dependabot.yml")


def test_dependabot_required_ci_jobs_matches_ci_workflow() -> None:
    ci_jobs = _extract_ci_job_names(CI_WORKFLOW_PATH.read_text(encoding="utf-8"))
    required_jobs = _extract_required_ci_jobs(
        DEPENDABOT_WORKFLOW_PATH.read_text(encoding="utf-8")
    )

    assert ci_jobs, "Expected at least one job in .github/workflows/ci.yml"
    assert "Backend (Postgres Migrations & RLS)" in ci_jobs
    assert required_jobs == ci_jobs, (
        "Dependabot required_ci_jobs drifted from .github/workflows/ci.yml. "
        f"Missing: {sorted(ci_jobs - required_jobs)}; "
        f"Extra: {sorted(required_jobs - ci_jobs)}"
    )
