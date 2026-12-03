from __future__ import annotations

from packaging.version import Version

from pip_audit._fix import (
    ResolvedFixVersion,
    SkippedFixVersion,
    resolve_fix_versions,
    resolve_fix_versions_complete,
)
from pip_audit._service import (
    Dependency,
    ResolvedDependency,
    SkippedDependency,
    VulnerabilityResult,
)
from pip_audit._service.osv import OsvAuditRound, OsvQueryResult, OsvService


class _ScriptedOsv(OsvService):
    def __init__(self, responses):
        self.timeout = None
        self.osv_url = OsvService.DEFAULT_OSV_URL
        self.session = None
        self._responses = responses
        self.calls: list[tuple[str, str]] = []

    def query_complete(self, spec):
        key = (spec.canonical_name, str(spec.version))
        self.calls.append(key)
        return self._responses[key]


def test_fix(vuln_service):
    dep = ResolvedDependency(name="foo", version=Version("0.5.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {
        dep: [
            VulnerabilityResult(
                id="fake-id",
                description="this is not a real result",
                fix_versions=[Version("1.0.0")],
                aliases=set(),
            )
        ]
    }
    fix_versions = list(resolve_fix_versions(vuln_service(), result))
    assert len(fix_versions) == 1
    assert fix_versions[0] == ResolvedFixVersion(dep=dep, version=Version("1.1.0"))
    assert not fix_versions[0].is_skipped()


def test_fix_skipped_deps(vuln_service):
    dep = SkippedDependency(name="foo", skip_reason="skip-reason")
    result: dict[Dependency, list[VulnerabilityResult]] = {
        dep: [
            VulnerabilityResult(
                id="fake-id",
                description="this is not a real result",
                fix_versions=[Version("1.0.0")],
                aliases=set(),
            )
        ]
    }
    fix_versions = list(resolve_fix_versions(vuln_service(), result))
    assert not fix_versions


def test_fix_no_vulns(vuln_service):
    dep = ResolvedDependency(name="foo", version=Version("0.5.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {dep: []}
    fix_versions = list(resolve_fix_versions(vuln_service(), result))
    assert not fix_versions


def test_fix_resolution_impossible(vuln_service):
    dep = ResolvedDependency(name="foo", version=Version("0.5.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {
        dep: [
            VulnerabilityResult(
                id="fake-id",
                description="this is not a real result",
                fix_versions=[],
                aliases=set(),
            )
        ]
    }
    fix_versions = list(resolve_fix_versions(vuln_service(), result))
    assert len(fix_versions) == 1
    assert fix_versions[0] == SkippedFixVersion(
        dep=dep,
        skip_reason="failed to fix dependency foo (0.5.0), unable to find fix version for "
        "vulnerability fake-id",
    )
    assert fix_versions[0].is_skipped()


def _qr(ids=(), *, complete=True, fix_versions=()):
    return OsvQueryResult(
        vulns=[
            VulnerabilityResult(
                id=vuln_id,
                description="fake",
                fix_versions=[Version(v) for v in fix_versions],
                aliases=set(),
            )
            for vuln_id in ids
        ],
        complete=complete,
    )


def test_resolve_fix_versions_complete_resolves_clean_chain():
    dep = ResolvedDependency("foo", Version("1.0.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {
        dep: [
            VulnerabilityResult(
                id="V-1",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases=set(),
            )
        ]
    }
    service = _ScriptedOsv(
        {
            ("foo", "1.0.0"): _qr(("V-1",), fix_versions=("1.1.0",)),
            ("foo", "1.1.0"): _qr(),
        }
    )
    round = OsvAuditRound(service, jobs=1)
    try:
        fixes = list(resolve_fix_versions_complete(round, result))
    finally:
        round.close()

    assert fixes == [ResolvedFixVersion(dep=dep, version=Version("1.1.0"))]


def test_resolve_fix_versions_complete_stops_on_incomplete_recheck():
    dep = ResolvedDependency("foo", Version("1.0.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {
        dep: [
            VulnerabilityResult(
                id="V-1",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases=set(),
            )
        ]
    }
    service = _ScriptedOsv(
        {
            ("foo", "1.0.0"): _qr(("V-1",), fix_versions=("1.1.0",)),
            ("foo", "1.1.0"): _qr(complete=False),
            # This answer must never be consulted: the chain stops at 1.1.0.
            ("foo", "1.2.0"): _qr(),
        }
    )
    round = OsvAuditRound(service, jobs=1)
    try:
        fixes = list(resolve_fix_versions_complete(round, result))
    finally:
        round.close()

    assert len(fixes) == 1
    assert fixes[0].is_skipped()
    assert "incomplete" in fixes[0].skip_reason
    # The chain stops at the incomplete 1.1.0 response; 1.2.0 is never queried.
    assert service.calls == [("foo", "1.1.0")]


def test_resolve_fix_versions_complete_other_packages_continue():
    slow = ResolvedDependency("slow", Version("1.0.0"))
    fast = ResolvedDependency("fast", Version("1.0.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {
        slow: [
            VulnerabilityResult(
                id="S-1",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases=set(),
            )
        ],
        fast: [
            VulnerabilityResult(
                id="F-1",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases=set(),
            )
        ],
    }
    service = _ScriptedOsv(
        {
            ("slow", "1.0.0"): _qr(("S-1",), fix_versions=("1.1.0",)),
            ("slow", "1.1.0"): _qr(complete=False),
            ("fast", "1.0.0"): _qr(("F-1",), fix_versions=("1.1.0",)),
            ("fast", "1.1.0"): _qr(),
        }
    )
    round = OsvAuditRound(service, jobs=2)
    try:
        fixes = list(resolve_fix_versions_complete(round, result))
    finally:
        round.close()

    by_name = {fix.dep.canonical_name: fix for fix in fixes}
    assert by_name["slow"].is_skipped()
    assert not by_name["fast"].is_skipped()
    assert by_name["fast"].version == Version("1.1.0")


def test_resolve_fix_versions_complete_impossible_when_no_fix_version():
    dep = ResolvedDependency("foo", Version("1.0.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {
        dep: [
            VulnerabilityResult(
                id="V-1",
                description="fake",
                fix_versions=[],
                aliases=set(),
            )
        ]
    }
    round = OsvAuditRound(_ScriptedOsv({}), jobs=1)
    try:
        fixes = list(resolve_fix_versions_complete(round, result))
    finally:
        round.close()

    assert fixes == [
        SkippedFixVersion(
            dep=dep,
            skip_reason="failed to fix dependency foo (1.0.0), unable to find fix version "
            "for vulnerability V-1",
        )
    ]


def test_resolve_fix_versions_complete_ignores_skipped_and_clean_deps():
    skipped = SkippedDependency(name="foo", skip_reason="skip-reason")
    clean = ResolvedDependency("bar", Version("1.0.0"))
    result: dict[Dependency, list[VulnerabilityResult]] = {skipped: [], clean: []}

    round = OsvAuditRound(_ScriptedOsv({}), jobs=1)
    try:
        assert list(resolve_fix_versions_complete(round, result)) == []
    finally:
        round.close()
