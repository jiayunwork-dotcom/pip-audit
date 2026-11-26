from __future__ import annotations

import json
from pathlib import Path

import pytest
from packaging.version import Version

from pip_audit._plan.joint import (
    MarkerEnvironmentError,
    build_manifest,
    joint_fix_plan,
    parse_marker_env,
    plan_is_applicable,
    plan_to_fix_versions,
)
from pip_audit._plan.planner import PlanStatus
from pip_audit._service.interface import ResolvedDependency, SkippedDependency

ASSETS = Path(__file__).parent.parent / "assets" / "plan"


def test_parse_marker_env_from_assignments():
    env = parse_marker_env(["python_version=3.11", "sys_platform=linux"])
    assert env == {"python_version": "3.11", "sys_platform": "linux"}


def test_parse_marker_env_from_file(tmp_path):
    path = tmp_path / "env.json"
    path.write_text(json.dumps({"python_version": "3.11", "platform_system": "Linux"}))
    env = parse_marker_env(env_file=path)
    assert env["platform_system"] == "Linux"


def test_assignment_overrides_file(tmp_path):
    path = tmp_path / "env.json"
    path.write_text(json.dumps({"python_version": "3.10"}))
    env = parse_marker_env(["python_version=3.12"], env_file=path)
    assert env["python_version"] == "3.12"


def test_parse_marker_env_rejects_bad_assignment():
    with pytest.raises(MarkerEnvironmentError, match="KEY=VALUE"):
        parse_marker_env(["no-equals-sign"])
    with pytest.raises(MarkerEnvironmentError, match="empty key"):
        parse_marker_env(["=value"])


def test_parse_marker_env_rejects_non_object_file(tmp_path):
    path = tmp_path / "env.json"
    path.write_text(json.dumps({"python_version": 3.11}))
    with pytest.raises(MarkerEnvironmentError, match="flat object"):
        parse_marker_env(env_file=path)


def test_parse_marker_env_missing_file(tmp_path):
    with pytest.raises(MarkerEnvironmentError, match="could not read"):
        parse_marker_env(env_file=tmp_path / "nope.json")


def test_build_manifest_skips_and_dedupes():
    manifest = build_manifest(
        [
            ResolvedDependency("Foo", Version("1.0")),
            ResolvedDependency("foo", Version("1.0")),
            SkippedDependency("bar", "skip"),
            ResolvedDependency("baz", Version("2.0")),
        ]
    )
    assert [(d.canonical_name, str(d.version)) for d in manifest] == [
        ("foo", "1.0"),
        ("baz", "2.0"),
    ]


def test_joint_fix_plan_accepts_path_and_catalog():
    manifest = [
        ResolvedDependency("alpha", Version("1.0.0")),
        ResolvedDependency("beta", Version("2.0.0")),
    ]
    from_path = joint_fix_plan(
        ASSETS / "catalog.complete.json", {"python_version": "3.11"}, manifest
    )
    assert from_path.status is PlanStatus.Optimal

    from pip_audit._plan import load_catalog

    catalog = load_catalog(ASSETS / "catalog.complete.json")
    from_object = joint_fix_plan(catalog, {"python_version": "3.11"}, manifest)
    assert from_object.assignment == from_path.assignment


def test_plan_to_fix_versions_only_contains_changes():
    manifest = [
        ResolvedDependency("alpha", Version("1.0.0")),
        ResolvedDependency("beta", Version("2.0.0")),
    ]
    plan = joint_fix_plan(
        ASSETS / "catalog.complete.json", {"python_version": "3.11"}, manifest
    )
    fixes = plan_to_fix_versions(plan)
    by_name = {f.dep.canonical_name: f for f in fixes}
    assert set(by_name) == {"alpha", "beta"}
    assert str(by_name["alpha"].version) == "1.1.0"
    assert str(by_name["alpha"].dep.version) == "1.0.0"
    assert str(by_name["beta"].version) == "2.1.0"


def test_plan_to_fix_versions_reuses_manifest_dependency_objects():
    # Uncanonicalized spelling must survive into the fix objects so callers
    # keying audit results by the original dependency keep working.
    manifest = [
        ResolvedDependency("Alpha", Version("1.0.0")),
        ResolvedDependency("BETA", Version("2.0.0")),
    ]
    plan = joint_fix_plan(
        ASSETS / "catalog.complete.json", {"python_version": "3.11"}, manifest
    )
    fixes = plan_to_fix_versions(plan, manifest)
    by_spelling = {f.dep.name: f for f in fixes}
    assert set(by_spelling) == {"Alpha", "BETA"}
    # The exact objects from the manifest are reused, not reconstructed.
    assert {f.dep for f in fixes} <= set(manifest)


def test_plan_to_fix_versions_empty_when_no_assignment():
    catalog_path = ASSETS / "catalog.complete.json"
    # Force infeasibility with an unsatisfiable external dependency via
    # a budget of zero on a bigger search: here simply use a missing package.
    plan = joint_fix_plan(
        catalog_path,
        {"python_version": "3.11"},
        [ResolvedDependency("ghost", Version("1.0"))],
    )
    assert plan.assignment is None
    assert plan_to_fix_versions(plan) == []


def test_plan_is_applicable_matches_status():
    manifest = [
        ResolvedDependency("alpha", Version("1.0.0")),
        ResolvedDependency("beta", Version("2.0.0")),
    ]
    optimal = joint_fix_plan(
        ASSETS / "catalog.complete.json", {"python_version": "3.11"}, manifest
    )
    assert optimal.status is PlanStatus.Optimal
    assert plan_is_applicable(optimal)

    inconclusive = joint_fix_plan(
        ASSETS / "catalog.basic.json",
        {"python_version": "3.11"},
        manifest,
    )
    assert inconclusive.status is PlanStatus.Inconclusive
    # A candidate exists but must not be auto-applied.
    assert inconclusive.assignment is not None
    assert not plan_is_applicable(inconclusive)


def test_plan_originals_track_manifest_versions():
    manifest = [
        ResolvedDependency("alpha", Version("1.0.0")),
        ResolvedDependency("beta", Version("2.0.0")),
    ]
    plan = joint_fix_plan(
        ASSETS / "catalog.complete.json", {"python_version": "3.11"}, manifest
    )
    assert plan.originals == {
        "alpha": Version("1.0.0"),
        "beta": Version("2.0.0"),
    }
    assert plan.changes["alpha"] == (Version("1.0.0"), Version("1.1.0"))
