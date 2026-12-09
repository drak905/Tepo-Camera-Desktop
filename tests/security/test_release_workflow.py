"""Security tests for CI/CD release pipeline, build provenance, entitlements, and lockfiles."""
from __future__ import annotations

import pathlib
import plistlib
import re

import pytest
import yaml

pytestmark = pytest.mark.unit

REPO = pathlib.Path(__file__).resolve().parents[2]
RELEASE_WORKFLOW = REPO / ".github" / "workflows" / "release.yml"
SECURITY_CI_WORKFLOW = REPO / ".github" / "workflows" / "security-ci.yml"
ENTITLEMENTS_PLIST = REPO / "packaging" / "macos" / "entitlements.plist"
LOCKFILE = REPO / "requirements-lock.txt"

_SHA_PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def _load_workflow(path: pathlib.Path) -> dict:
    assert path.is_file(), f"Missing workflow file: {path}"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def _workflow_triggers(data: dict) -> dict:
    if "on" in data:
        return data["on"]
    return data.get(True, {})


def _iter_steps(data: dict):
    jobs = data.get("jobs", {})
    assert isinstance(jobs, dict) and jobs
    for job_id, job in jobs.items():
        for idx, step in enumerate(job.get("steps", [])):
            yield job_id, job, idx, step


def test_release_workflow_parses_with_triggers_and_least_privilege_permissions():
    wf = _load_workflow(RELEASE_WORKFLOW)
    triggers = _workflow_triggers(wf)
    assert "push" in triggers and triggers["push"].get("tags") == ["v*.*.*"]
    assert "workflow_dispatch" in triggers
    dry_run = triggers["workflow_dispatch"].get("inputs", {}).get("dry_run", {})
    assert dry_run.get("type") == "boolean"
    top_perms = wf.get("permissions")
    assert top_perms == {} or top_perms == "read-all", f"Unexpected top-level permissions: {top_perms!r}"


@pytest.mark.parametrize("workflow_path", [RELEASE_WORKFLOW, SECURITY_CI_WORKFLOW], ids=["release", "security-ci"])
def test_all_github_actions_are_pinned_to_40_char_commit_sha(workflow_path: pathlib.Path):
    wf = _load_workflow(workflow_path)
    uses_entries = []
    for job_id, _job, idx, step in _iter_steps(wf):
        uses = step.get("uses")
        if uses is not None:
            uses_entries.append((job_id, idx, uses))
            assert _SHA_PIN_RE.fullmatch(uses.strip()), (
                f"{workflow_path.name}:{job_id}[{idx}] action {uses!r} must be pinned to a 40-char lowercase hex SHA"
            )
    assert uses_entries, f"No uses: entries found in {workflow_path}"


def test_release_workflow_has_attestation_and_least_privilege_job_permissions():
    wf = _load_workflow(RELEASE_WORKFLOW)
    attest_jobs = []
    for job_id, job, _idx, step in _iter_steps(wf):
        uses = step.get("uses", "")
        if uses.startswith("actions/attest-build-provenance@"):
            attest_jobs.append((job_id, job.get("permissions", {})))
    assert attest_jobs, "actions/attest-build-provenance step missing from release.yml"
    for job_id, perms in attest_jobs:
        assert perms.get("id-token") == "write", f"{job_id} must grant id-token: write"
        assert perms.get("attestations") == "write", f"{job_id} must grant attestations: write"
        assert perms.get("contents") == "write", f"{job_id} must grant contents: write"


def test_release_workflow_generates_sha256sums():
    wf = _load_workflow(RELEASE_WORKFLOW)
    runs = [step.get("run", "") for _j, _job, _i, step in _iter_steps(wf)]
    assert any("SHA256SUMS.txt" in r for r in runs), "SHA256SUMS.txt generation step missing"


def test_macos_keychain_cleanup_always_runs():
    wf = _load_workflow(RELEASE_WORKFLOW)
    cleanup_steps = [
        step for _j, _job, _i, step in _iter_steps(wf)
        if "delete-keychain" in step.get("run", "")
    ]
    assert cleanup_steps, "macOS temporary keychain cleanup step missing"
    assert any(str(step.get("if", "")).strip() == "always()" for step in cleanup_steps)


def test_unsigned_dry_run_cannot_publish_official_release_assets():
    wf = _load_workflow(RELEASE_WORKFLOW)
    jobs = wf.get("jobs", {})
    all_runs = "\n".join(step.get("run", "") for _j, _job, _i, step in _iter_steps(wf))
    assert "-unsigned" in all_runs, "Unsigned fallback must rename artifacts with -unsigned suffix"

    release_steps = [step for _j, _job, _i, step in _iter_steps(wf) if step.get("uses", "").startswith("softprops/action-gh-release@")]
    assert release_steps, "softprops/action-gh-release step missing"
    for step in release_steps:
        cond = str(step.get("if", ""))
        assert "refs/tags/v" in cond and "dry_run" in cond, f"Release publish step must guard against dry_run and non-tags: {cond!r}"

    # Release job must also fail before publishing if any *-unsigned.* artifact exists
    rel_job_runs = "\n".join(step.get("run", "") for step in jobs.get("release", {}).get("steps", []))
    assert "-unsigned" in rel_job_runs, "release job must verify no *-unsigned artifacts are published"
    assert "xattr -dr com.apple.quarantine" not in wf.get("jobs", {}).get("release", {}).__repr__()


def test_macos_entitlements_plist_is_minimal_and_valid():
    assert ENTITLEMENTS_PLIST.is_file(), f"Missing {ENTITLEMENTS_PLIST}"
    data = plistlib.loads(ENTITLEMENTS_PLIST.read_bytes())
    assert isinstance(data, dict)
    assert data.get("com.apple.security.cs.disable-executable-page-protection") is not True
    assert data.get("com.apple.security.get-task-allow") is not True


def test_requirements_lockfile_has_sha256_hashes():
    assert LOCKFILE.is_file(), "requirements-lock.txt missing"
    text = LOCKFILE.read_text(encoding="utf-8")
    assert "--hash=sha256:" in text
