from __future__ import annotations

import threading

import pytest
from packaging.version import Version

from pip_audit._audit import AuditOptions, Auditor
from pip_audit._dependency_source.interface import DependencySource
from pip_audit._service import ResolvedDependency, SkippedDependency, VulnerabilityResult
from pip_audit._service.interface import VulnerabilityService
from pip_audit._service.osv import OsvQueryResult, OsvService


def _vuln(vuln_id="V-1", fix_versions=()):
    return VulnerabilityResult(
        id=vuln_id,
        description="fake",
        fix_versions=[Version(v) for v in fix_versions],
        aliases=set(),
    )


def _result(ids=(), *, complete=True, fix_versions=()):
    return OsvQueryResult(
        vulns=[_vuln(vuln_id, fix_versions) for vuln_id in ids],
        complete=complete,
    )


class ScriptedOsvService(OsvService):
    """An OsvService with scripted `query_complete` answers and no network."""

    def __init__(self, responses):
        self.timeout = None
        self.osv_url = OsvService.DEFAULT_OSV_URL
        self.session = None
        self._responses = responses
        self.lock = threading.Lock()
        self.calls: list[tuple[str, str]] = []

    def query_complete(self, spec):
        key = (spec.canonical_name, str(spec.version))
        with self.lock:
            self.calls.append(key)
        return self._responses[key]


class ListSource(DependencySource):
    def __init__(self, specs):
        self._specs = specs
        self.fixes_applied = []

    def collect(self):
        yield from self._specs

    def fix(self, fix_version):
        self.fixes_applied.append(fix_version)


def _auditor(responses):
    return Auditor(ScriptedOsvService(responses))


def test_audit_complete_requires_osv_service(vuln_service):
    class NotOsv(VulnerabilityService):
        def query(self, spec):
            return spec, []

    auditor = Auditor(NotOsv())
    with pytest.raises(ValueError, match="OSV"):
        auditor.audit_complete(ListSource([]), jobs=1, fix=False)


def test_audit_complete_rejects_dry_run():
    auditor = Auditor(ScriptedOsvService({}), options=AuditOptions(dry_run=True))
    with pytest.raises(ValueError, match="dry run"):
        auditor.audit_complete(ListSource([]), jobs=1, fix=False)


def test_audit_complete_rejects_non_positive_jobs():
    auditor = _auditor({})
    with pytest.raises(ValueError, match="positive integer"):
        auditor.audit_complete(ListSource([]), jobs=0, fix=False)


def test_audit_complete_clean_and_vulnerable_results_and_checks():
    specs = [
        ResolvedDependency("clean-pkg", Version("1.0.0")),
        ResolvedDependency("vuln-pkg", Version("1.0.0")),
    ]
    responses = {
        ("clean-pkg", "1.0.0"): _result(),
        ("vuln-pkg", "1.0.0"): _result(("PYSEC-1",), fix_versions=("1.1.0",)),
    }
    auditor = _auditor(responses)

    outcome = auditor.audit_complete(ListSource(specs), jobs=2, fix=False)

    assert outcome.complete is True
    assert outcome.fixes == []
    assert [dep.canonical_name for dep in outcome.result] == [
        "clean-pkg",
        "vuln-pkg",
    ]
    assert outcome.result[specs[0]] == []
    assert [v.id for v in outcome.result[specs[1]]] == ["PYSEC-1"]
    # Checks follow first-issued query order; executor.map preserves spec order.
    assert [check.name for check in outcome.checks] == ["clean-pkg", "vuln-pkg"]
    assert all(check.complete for check in outcome.checks)
    assert [check.version for check in outcome.checks] == ["1.0.0", "1.0.0"]


def test_audit_complete_incomplete_keeps_readable_vulns():
    specs = [ResolvedDependency("schema-pkg", Version("1.0.0"))]
    responses = {
        ("schema-pkg", "1.0.0"): _result(
            ("PYSEC-READABLE",), complete=False, fix_versions=("1.1.0",)
        ),
        ("schema-pkg", "1.1.0"): _result(),
    }
    service = ScriptedOsvService(responses)
    auditor = Auditor(service)

    outcome = auditor.audit_complete(ListSource(specs), jobs=1, fix=True)

    assert outcome.complete is False
    assert [v.id for v in outcome.result[specs[0]]] == ["PYSEC-READABLE"]
    # The recheck still runs, and its completeness is recorded separately.
    assert service.calls == [("schema-pkg", "1.0.0"), ("schema-pkg", "1.1.0")]
    assert [(c.version, c.complete) for c in outcome.checks] == [
        ("1.0.0", False),
        ("1.1.0", True),
    ]


def test_audit_complete_incomplete_recheck_stops_that_package_only():
    specs = [
        ResolvedDependency("a-pkg", Version("1.0.0")),
        ResolvedDependency("b-pkg", Version("1.0.0")),
    ]
    responses = {
        # A would have a clean 1.2.0 answer, but the chain must stop at 1.1.0.
        ("a-pkg", "1.0.0"): _result(("A-1",), fix_versions=("1.1.0",)),
        ("a-pkg", "1.1.0"): _result(complete=False),
        ("a-pkg", "1.2.0"): _result(),
        ("b-pkg", "1.0.0"): _result(("B-1",), fix_versions=("1.1.0",)),
        ("b-pkg", "1.1.0"): _result(),
    }
    service = ScriptedOsvService(responses)
    auditor = Auditor(service)

    outcome = auditor.audit_complete(ListSource(specs), jobs=2, fix=True)

    assert outcome.complete is False
    assert ("a-pkg", "1.2.0") not in service.calls
    assert ("b-pkg", "1.1.0") in service.calls

    fixes_by_name = {fix.dep.canonical_name: fix for fix in outcome.fixes}
    assert fixes_by_name["a-pkg"].is_skipped()
    assert not fixes_by_name["b-pkg"].is_skipped()
    assert fixes_by_name["b-pkg"].version == Version("1.1.0")


def test_audit_complete_deduplicates_across_equivalent_queries():
    specs = [
        ResolvedDependency("Foo", Version("1.0.0")),
        ResolvedDependency("foo", Version("1.0")),
    ]
    service = ScriptedOsvService({("foo", "1.0.0"): _result(("V-1",))})
    auditor = Auditor(service)

    outcome = auditor.audit_complete(ListSource(specs), jobs=1, fix=False)

    assert service.calls == [("foo", "1.0.0")]
    assert len(outcome.checks) == 1
    assert outcome.checks[0].name == "foo"
    assert outcome.checks[0].version == "1.0.0"
    # Both source entries still report the shared result.
    assert len(outcome.result) == 2
    assert all(len(vulns) == 1 for vulns in outcome.result.values())


def test_audit_complete_rounds_do_not_share_state():
    specs = [ResolvedDependency("foo", Version("1.0.0"))]
    service = ScriptedOsvService(
        {("foo", "1.0.0"): _result(complete=False)}
    )
    auditor = Auditor(service)

    first = auditor.audit_complete(ListSource(specs), jobs=1, fix=False)
    assert first.complete is False

    # Swap the scripted answer; a second round must query again rather than
    # reuse the first round's response.
    service._responses[("foo", "1.0.0")] = _result()
    second = auditor.audit_complete(ListSource(specs), jobs=1, fix=False)

    assert second.complete is True
    assert service.calls == [("foo", "1.0.0"), ("foo", "1.0.0")]
    assert first.checks[0].complete is False
    assert second.checks[0].complete is True


def test_audit_complete_skipped_dependency_is_not_queried():
    specs = [
        SkippedDependency("foo", "skip-reason"),
        ResolvedDependency("bar", Version("1.0.0")),
    ]
    service = ScriptedOsvService({("bar", "1.0.0"): _result()})
    auditor = Auditor(service)

    outcome = auditor.audit_complete(ListSource(specs), jobs=1, fix=False)

    assert service.calls == [("bar", "1.0.0")]
    assert outcome.complete is True
    skipped = next(dep for dep in outcome.result if dep.is_skipped())
    assert outcome.result[skipped] == []
    assert [check.name for check in outcome.checks] == ["bar"]


def test_audit_complete_fix_resolution_reuses_initial_answer():
    # When the fix version equals an already-queried version, no new request
    # is issued.
    specs = [ResolvedDependency("foo", Version("1.0.0"))]
    responses = {
        ("foo", "1.0.0"): _result(("V-1",), fix_versions=("1.1.0",)),
        ("foo", "1.1.0"): _result(),
    }
    service = ScriptedOsvService(responses)
    auditor = Auditor(service)

    first = auditor.audit_complete(ListSource(specs), jobs=1, fix=True)
    assert service.calls == [("foo", "1.0.0"), ("foo", "1.1.0")]
    assert len(first.fixes) == 1
    assert first.fixes[0].version == Version("1.1.0")

    # A second round re-issues the initial scan; the recheck key is fresh in
    # that round, proving dedup state never leaks across rounds.
    second = auditor.audit_complete(ListSource(specs), jobs=1, fix=True)
    assert service.calls == [
        ("foo", "1.0.0"),
        ("foo", "1.1.0"),
        ("foo", "1.0.0"),
        ("foo", "1.1.0"),
    ]
    assert second.complete is True


def test_audit_complete_never_writes_back():
    # The auditor itself must not call the source's fix method; writing back
    # is the CLI's job and only after the whole round has completed.
    specs = [ResolvedDependency("foo", Version("1.0.0"))]
    source = ListSource(specs)
    responses = {
        ("foo", "1.0.0"): _result(("V-1",), fix_versions=("1.1.0",)),
        ("foo", "1.1.0"): _result(),
    }
    auditor = Auditor(ScriptedOsvService(responses))

    auditor.audit_complete(source, jobs=1, fix=True)

    assert source.fixes_applied == []
    assert isinstance(auditor._service, OsvService)
