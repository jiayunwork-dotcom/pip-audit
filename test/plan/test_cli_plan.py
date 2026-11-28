"""
CLI wiring for offline joint fix planning.
"""

from __future__ import annotations

import json

import pretend
import pytest
from packaging.version import Version

import pip_audit._cli
from pip_audit._plan import PlanResult, PlanStats, PlanStatus
from pip_audit._service.interface import ResolvedDependency

CATALOG = {
    "schema_version": 1,
    "packages": {
        "alpha": {
            "versions": {
                "1.0.0": {
                    "query_status": "queried",
                    "requires_dist": ["beta >=2.0.0"],
                    "vulnerabilities": [{"id": "VULN-A", "aliases": ["CVE-A"], "description": ""}],
                },
                "1.1.0": {
                    "query_status": "queried",
                    "requires_dist": ["beta >=2.1.0"],
                    "vulnerabilities": [],
                },
            }
        },
        "beta": {
            "versions": {
                "2.0.0": {
                    "query_status": "queried",
                    "requires_dist": [],
                    "vulnerabilities": [{"id": "VULN-B", "aliases": [], "description": ""}],
                },
                "2.1.0": {
                    "query_status": "queried",
                    "requires_dist": [],
                    "vulnerabilities": [],
                },
            }
        },
    },
}


@pytest.fixture
def catalog_path(tmp_path):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(CATALOG))
    return path


def _vuln(id_):
    return pretend.stub(
        id=id_,
        aliases=set(),
        description="",
        fix_versions=[],
        has_any_id=lambda ignored, id_=id_: id_ in ignored,
    )


def _patched_audit(monkeypatch, captured, *, fix_recorder=None):
    dummysource = pretend.stub(
        fix=fix_recorder or (lambda fv: None),
    )
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)

    alpha = ResolvedDependency(name="alpha", version=Version("1.0.0"))
    beta = ResolvedDependency(name="beta", version=Version("2.0.0"))
    deps = [
        (alpha, [_vuln("VULN-A")]),
        (beta, [_vuln("VULN-B")]),
    ]
    captured["deps"] = deps
    auditor = pretend.stub(audit=lambda source: deps)
    monkeypatch.setattr(pip_audit._cli, "Auditor", lambda *a, **kw: auditor)
    # The per-package resolver must never run under joint planning.
    monkeypatch.setattr(
        pip_audit._cli,
        "resolve_fix_versions",
        pretend.raiser(AssertionError("per-package resolver must not run")),
    )
    return dummysource


def _run_cli(monkeypatch, args, output_path):
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args(args))
    try:
        pip_audit._cli.audit()
    except SystemExit as e:
        return e.code
    return 0


def test_cli_joint_plan_optimal_json(monkeypatch, tmp_path, catalog_path):
    output = tmp_path / "out.json"
    captured = {}
    applied = []
    _patched_audit(monkeypatch, captured, fix_recorder=lambda fv: applied.append(fv))

    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--plan-marker-env",
            "python_version=3.11",
            "--fix",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 0
    document = json.loads(output.read_text())
    plan = document["plan"]
    assert plan["status"] == "optimal"
    assert plan["changed_packages"] == 2
    assert plan["stats"]["expansion_budget"] is None
    # Both vulnerable packages were actually fixed through the source.
    assert {f.dep.canonical_name for f in applied} == {"alpha", "beta"}


def test_cli_joint_plan_with_uncanonicalized_dep_names(monkeypatch, tmp_path, catalog_path):
    # The audit result keys dependencies by their original spelling while the
    # planner works on canonical names. Reusing the original dependency
    # objects keeps the CLI's `result[fix.dep]` lookups working.
    output = tmp_path / "out.json"
    dummysource = pretend.stub(fix=lambda fv: applied.append(fv))
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)
    applied = []

    alpha = ResolvedDependency(name="Alpha", version=Version("1.0.0"))
    beta = ResolvedDependency(name="BETA", version=Version("2.0.0"))
    deps = [
        (alpha, [_vuln("VULN-A")]),
        (beta, [_vuln("VULN-B")]),
    ]
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        lambda *a, **kw: pretend.stub(audit=lambda source: deps),
    )
    monkeypatch.setattr(
        pip_audit._cli,
        "resolve_fix_versions",
        pretend.raiser(AssertionError("per-package resolver must not run")),
    )

    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--plan-marker-env",
            "python_version=3.11",
            "--fix",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 0
    # The fix objects carry the original uncanonicalized name spelling.
    assert {f.dep.name for f in applied} == {"Alpha", "BETA"}
    assert {f.dep.canonical_name for f in applied} == {"alpha", "beta"}


def test_cli_joint_plan_inconclusive_does_not_apply(monkeypatch, tmp_path, catalog_path):
    # Add an unqueried newer alpha so the data is incomplete; the found
    # candidate must be reported but never auto-applied.
    document = json.loads(catalog_path.read_text())
    document["packages"]["alpha"]["versions"]["1.2.0"] = {
        "query_status": "unknown",
        "requires_dist": [],
        "vulnerabilities": [],
    }
    catalog_path.write_text(json.dumps(document))

    output = tmp_path / "out.json"
    applied = []
    _patched_audit(monkeypatch, {}, fix_recorder=lambda fv: applied.append(fv))

    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--plan-marker-env",
            "python_version=3.11",
            "--fix",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 1
    rendered = json.loads(output.read_text())
    assert rendered["plan"]["status"] == "inconclusive"
    assert rendered["plan"]["assignment"] is not None
    # Inconclusive plans constrain suggestions but are not written out.
    assert applied == []


def test_cli_budget_exhaustion_is_inconclusive(monkeypatch, tmp_path, catalog_path):
    output = tmp_path / "out.json"
    _patched_audit(monkeypatch, {})
    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--plan-marker-env",
            "python_version=3.11",
            "--plan-expansion-budget",
            "0",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 1
    rendered = json.loads(output.read_text())
    assert rendered["plan"]["status"] == "inconclusive"
    assert rendered["plan"]["stats"]["budget_exhausted"] is True
    assert rendered["plan"]["stats"]["expansions"] == 0


def test_cli_ignore_vuln_is_respected(monkeypatch, tmp_path, catalog_path):
    output = tmp_path / "out.json"
    applied = []
    _patched_audit(monkeypatch, {}, fix_recorder=lambda fv: applied.append(fv))
    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--plan-marker-env",
            "python_version=3.11",
            "--ignore-vuln",
            "VULN-A",
            "--ignore-vuln",
            "VULN-B",
            "--fix",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 0
    rendered = json.loads(output.read_text())
    assert rendered["plan"]["status"] == "optimal"
    assert rendered["plan"]["changed_packages"] == 0
    assert applied == []


def test_cli_bad_catalog_is_fatal(monkeypatch, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(
        pip_audit._cli,
        "_parse_args",
        lambda *a: parser.parse_args(["--plan-catalog", str(bad), "--progress-spinner", "off"]),
    )
    with pytest.raises(SystemExit) as exc:
        pip_audit._cli.audit()
    assert exc.value.code == 1


def test_cli_marker_env_file(monkeypatch, tmp_path, catalog_path):
    env_file = tmp_path / "env.json"
    env_file.write_text(json.dumps({"python_version": "3.11"}))
    output = tmp_path / "out.json"
    _patched_audit(monkeypatch, {})
    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--plan-marker-env-file",
            str(env_file),
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 0
    assert json.loads(output.read_text())["plan"]["status"] == "optimal"


def test_cli_dry_run_does_not_apply(monkeypatch, tmp_path, catalog_path):
    output = tmp_path / "out.json"
    applied = []
    _patched_audit(monkeypatch, {}, fix_recorder=lambda fv: applied.append(fv))
    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--plan-marker-env",
            "python_version=3.11",
            "--fix",
            "--dry-run",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 0
    assert applied == []
    assert json.loads(output.read_text())["plan"]["status"] == "optimal"


def test_plan_status_enum_values():
    # Guard the wire values embedded in the JSON report.
    assert PlanStatus.Optimal.value == "optimal"
    assert PlanStatus.Infeasible.value == "infeasible"
    assert PlanStatus.Inconclusive.value == "inconclusive"


def test_plan_result_frozen_contract():
    result = PlanResult(
        status=PlanStatus.Optimal,
        assignment={"a": Version("1.0")},
        originals={"a": Version("1.0")},
        stats=PlanStats(),
    )
    with pytest.raises(Exception):
        result.status = PlanStatus.Infeasible  # type: ignore[misc]


def test_cli_policy_applies_to_joint_plan(monkeypatch, tmp_path, catalog_path):
    """A policy scoped to the manifest version lets the joint plan keep it."""
    # alpha 1.0.0 carries VULN-A; waive it for <1.1.0. Then alpha stays put and
    # only beta (whose VULN-B is not waived) must move to 2.1.0.
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "id": "waive-alpha",
                        "package": "alpha",
                        "versions": "<1.1.0",
                        "vulnerabilities": ["VULN-A"],
                        "decision": "exempt",
                        "reason": "accepted",
                        "expires": "2030-01-01T00:00:00Z",
                    }
                ]
            }
        )
    )
    output = tmp_path / "out.json"
    _patched_audit(monkeypatch, {})
    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--audit-policy",
            str(policy_path),
            "--audit-time",
            "2026-11-28T00:00:00Z",
            "--plan-marker-env",
            "python_version=3.11",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 0
    plan = json.loads(output.read_text())["plan"]
    assert plan["status"] == "optimal"
    assert plan["changed_packages"] == 1
    assignment = {entry["name"]: entry["planned_version"] for entry in plan["assignment"]}
    assert assignment == {"alpha": "1.0.0", "beta": "2.1.0"}


def test_cli_policy_expired_entry_does_not_waive_candidate(monkeypatch, tmp_path, catalog_path):
    # Same waiver as above, but expired at the audit instant: alpha must move
    # too, and its 1.1.0 requires beta>=2.1.0, so both change.
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "id": "waive-alpha",
                        "package": "alpha",
                        "versions": "<1.1.0",
                        "vulnerabilities": ["VULN-A"],
                        "decision": "exempt",
                        "reason": "accepted",
                        "expires": "2026-01-01T00:00:00Z",
                    }
                ]
            }
        )
    )
    output = tmp_path / "out.json"
    _patched_audit(monkeypatch, {})
    code = _run_cli(
        monkeypatch,
        [
            "--plan-catalog",
            str(catalog_path),
            "--audit-policy",
            str(policy_path),
            "--audit-time",
            "2026-11-28T00:00:00Z",
            "--plan-marker-env",
            "python_version=3.11",
            "--format",
            "json",
            "--progress-spinner",
            "off",
            "-o",
            str(output),
        ],
        output,
    )
    assert code == 0
    plan = json.loads(output.read_text())["plan"]
    assert plan["changed_packages"] == 2
