from __future__ import annotations

import json
import threading
from pathlib import Path

import pretend  # type: ignore
import pytest
from packaging.version import Version
from requests.exceptions import ConnectTimeout, HTTPError

import pip_audit._service as service
from pip_audit._service import ResolvedDependency
from pip_audit._service.osv import OsvAuditRound

_ASSETS = Path(__file__).parent.parent / "assets" / "osv"


def _asset_payload(name: str):
    with (_ASSETS / name).open() as f:
        return json.load(f)


def _osv_with_payload(monkeypatch, payload):
    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)
    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)
    return osv, post


class ScriptedOsvService(service.OsvService):
    """
    An `OsvService` whose responses are fully scripted, without any network
    access. Scripts key on `(canonical name, version string)`; blocking keys
    release their response only when the matching event is set, which allows
    concurrency behavior to be driven deterministically.
    """

    def __init__(self, responses, *, blocking=None):
        # Skip the real OsvService construction: no HTTP session is needed.
        self.timeout = None
        self.osv_url = service.OsvService.DEFAULT_OSV_URL
        self.session = None
        self._responses = dict(responses)
        self._blocking = dict(blocking or {})
        self._events = {key: threading.Event() for key in self._blocking}
        self.lock = threading.Lock()
        self.calls: list[tuple[str, str]] = []
        self.in_flight = 0
        self.max_in_flight = 0

    def _release(self, key):
        self._events[key].set()

    def query_complete(self, spec):
        key = (spec.canonical_name, str(spec.version))
        with self.lock:
            self.calls.append(key)
            self.in_flight += 1
            self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            if key in self._events:
                self._events[key].wait()
            return self._responses[key]
        finally:
            with self.lock:
                self.in_flight -= 1


def get_mock_session(func):
    class MockSession:
        def __init__(self, create_response):
            self.create_response = create_response

        def post(self, url, **kwargs):
            return self.create_response()

    return MockSession(func)


@pytest.mark.online
def test_osv():
    osv = service.OsvService()
    dep = service.ResolvedDependency("jinja2", Version("2.4.1"))
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) > 0


@pytest.mark.online
def test_osv_uses_canonical_package_name():
    # OSV's API only recognizes canonicalized package names, so make sure
    # that our adapter is canonicalizing any dependencies passed into it.
    osv = service.OsvService()
    dep = service.ResolvedDependency("PyYAML", Version("5.3"))
    _, results = osv.query(dep)

    assert len(results) > 0


@pytest.mark.online
def test_osv_version_ranges():
    # Try a package with vulnerabilities that have an explicitly stated introduced and fixed
    # version
    osv = service.OsvService()
    dep = service.ResolvedDependency("ansible", Version("2.8.0"))
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) > 0


@pytest.mark.online
def test_osv_multiple_pkg():
    osv = service.OsvService()
    deps: list[service.Dependency] = [
        service.ResolvedDependency("jinja2", Version("2.4.1")),
        service.ResolvedDependency("flask", Version("0.5")),
    ]
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter(deps))
    )

    assert len(results) == 2
    assert deps[0] in results and deps[1] in results

    assert len(results[deps[0]]) > 0
    assert len(results[deps[1]]) > 0


@pytest.mark.online
def test_osv_no_vuln():
    osv = service.OsvService()
    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0


def test_osv_connection_error(monkeypatch):
    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", pretend.raiser(ConnectTimeout))

    dep = service.ResolvedDependency("jinja2", Version("2.4.1"))
    with pytest.raises(
        service.ConnectionError, match="Could not connect to OSV's vulnerability feed"
    ):
        dict(osv.query_all(iter([dep])))


def test_osv_error_response(monkeypatch):
    def raise_for_status():
        raise HTTPError

    response = pretend.stub(raise_for_status=pretend.call_recorder(raise_for_status))
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("jinja2", Version("2.4.1"))
    with pytest.raises(service.ServiceError):
        dict(osv.query_all(iter([dep])))

    assert len(post.calls) == 1
    assert len(response.raise_for_status.calls) == 1


def test_osv_skipped_dep():
    osv = service.OsvService()
    dep = service.SkippedDependency(name="foo", skip_reason="skip-reason")
    results: dict[service.Dependency, list[service.VulnerabilityResult]] = dict(
        osv.query_all(iter([dep]))
    )

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0


@pytest.mark.parametrize("version", ["0.0.0", "2.0.0", "2.3.4"])
def test_osv_unsupported_schema_version(monkeypatch, version):
    logger = pretend.stub(warning=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)

    payload = {
        "vulns": [
            {"schema_version": version},
        ]
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert logger.warning.calls == [pretend.call(f"Unsupported OSV schema version: {version}")]

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0


@pytest.mark.parametrize(
    ["summary", "details", "description"],
    [
        ("fakesummary", "fakedetails", "fakesummary"),
        ("fakesummary\nanother line", "fakedetails", "fakesummary another line"),
        (None, "fakedetails", "fakedetails"),
        (None, "fakedetails\nanother line", "fakedetails another line"),
        (None, None, "N/A"),
    ],
)
def test_osv_vuln_description_fallbacks(monkeypatch, summary, details, description):
    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "summary": summary,
                "details": details,
                "affected": [
                    {
                        "package": {"name": "foo", "ecosystem": "PyPI"},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.0.1"}]}],
                    }
                ],
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 1

    assert vulns[0].description == description


def test_osv_vuln_affected_missing(monkeypatch):
    logger = pretend.stub(warning=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)

    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "summary": "fakesummary",
                "details": "fakedetails",
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0

    assert logger.warning.calls == [
        pretend.call("OSV vuln entry 'fakeid' is missing 'affected' list")
    ]


def test_osv_vuln_ranges_missing(monkeypatch):
    # An affected entry with no 'ranges' key is valid per the OSV schema
    # (ranges is optional); pip-audit should not crash with a KeyError.
    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "summary": "fakesummary",
                "details": "fakedetails",
                "affected": [
                    {
                        "package": {"name": "foo", "ecosystem": "PyPI"},
                        "versions": ["1.0.0"],
                    }
                ],
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    # No fix versions available without ranges, so the vuln is still reported
    # but with an empty fix_versions list (no KeyError raised).
    vulns = results[dep]
    assert len(vulns) == 1
    assert vulns[0].fix_versions == []


def test_osv_vuln_withdrawn(monkeypatch):
    logger = pretend.stub(debug=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)

    payload = {
        "vulns": [
            {
                "id": "fakeid",
                "withdrawn": "some-datetime",
            }
        ],
    }

    response = pretend.stub(raise_for_status=lambda: None, json=lambda: payload)
    post = pretend.call_recorder(lambda *a, **kw: response)

    osv = service.OsvService()
    monkeypatch.setattr(osv.session, "post", post)

    dep = service.ResolvedDependency("foo", Version("1.0.0"))
    results = dict(osv.query_all(iter([dep])))

    assert len(results) == 1
    assert dep in results

    vulns = results[dep]
    assert len(vulns) == 0

    assert logger.debug.calls == [
        pretend.call("OSV vuln entry 'fakeid' marked as withdrawn at some-datetime")
    ]


# ---------------------------------------------------------------------------
# Completeness-requiring query parsing (`OsvService.query_complete`)
# ---------------------------------------------------------------------------


def test_query_complete_empty_object_is_complete(monkeypatch):
    osv, post = _osv_with_payload(monkeypatch, _asset_payload("empty-object.json"))
    result = osv.query_complete(ResolvedDependency("foo", Version("1.0.0")))

    assert result.complete is True
    assert result.vulns == []
    assert len(post.calls) == 1


def test_query_complete_empty_vulns_is_complete(monkeypatch):
    osv, post = _osv_with_payload(monkeypatch, _asset_payload("empty-vulns.json"))
    result = osv.query_complete(ResolvedDependency("foo", Version("1.0.0")))

    assert result.complete is True
    assert result.vulns == []
    assert len(post.calls) == 1


def test_query_complete_readable_advisories_are_complete(monkeypatch):
    osv, post = _osv_with_payload(monkeypatch, _asset_payload("vuln-1.0.0.json"))
    result = osv.query_complete(ResolvedDependency("vuln-pkg", Version("1.0.0")))

    assert result.complete is True
    assert len(result.vulns) == 1
    assert result.vulns[0].id == "PYSEC-VULN-1"
    assert result.vulns[0].fix_versions == [Version("1.1.0")]
    assert len(post.calls) == 1


def test_query_complete_unsupported_schema_is_incomplete_but_keeps_vulns(monkeypatch):
    logger = pretend.stub(warning=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)
    osv, post = _osv_with_payload(monkeypatch, _asset_payload("incomplete-schema.json"))

    result = osv.query_complete(ResolvedDependency("schema-pkg", Version("1.0.0")))

    assert result.complete is False
    assert [v.id for v in result.vulns] == ["PYSEC-VULN-1"]
    assert len(post.calls) == 1


def test_query_complete_missing_affected_is_incomplete_but_keeps_vulns(monkeypatch):
    logger = pretend.stub(warning=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(service.osv, "logger", logger)
    osv, post = _osv_with_payload(
        monkeypatch, _asset_payload("incomplete-missing-affected.json")
    )

    result = osv.query_complete(ResolvedDependency("affected-pkg", Version("1.0.0")))

    assert result.complete is False
    assert [v.id for v in result.vulns] == ["PYSEC-VULN-1"]
    assert len(post.calls) == 1


def test_query_complete_withdrawn_advisory_does_not_affect_completeness(monkeypatch):
    osv, post = _osv_with_payload(monkeypatch, _asset_payload("withdrawn.json"))
    result = osv.query_complete(ResolvedDependency("withdrawn-pkg", Version("1.0.0")))

    assert result.complete is True
    assert result.vulns == []
    assert len(post.calls) == 1


def test_query_legacy_path_still_skips_unreadable_advisories(monkeypatch):
    # The ordinary `query` path keeps its historical behavior: unreadable
    # advisories are skipped without surfacing incompleteness.
    osv, post = _osv_with_payload(monkeypatch, _asset_payload("incomplete-schema.json"))
    spec, vulns = osv.query(ResolvedDependency("schema-pkg", Version("1.0.0")))

    assert spec.canonical_name == "schema-pkg"
    assert [v.id for v in vulns] == ["PYSEC-VULN-1"]
    assert len(post.calls) == 1


# ---------------------------------------------------------------------------
# `OsvAuditRound`: deduplication, job limits, checks and isolation
# ---------------------------------------------------------------------------


def _r(vuln_ids=(), *, complete=True):
    vulns = [
        service.VulnerabilityResult(
            id=vuln_id, description="fake", fix_versions=[], aliases=set()
        )
        for vuln_id in vuln_ids
    ]
    return service.osv.OsvQueryResult(vulns=vulns, complete=complete)


def test_audit_round_deduplicates_equivalent_versions():
    responses = {("foo", "1.0.0"): _r(("V-1",))}
    round = OsvAuditRound(ScriptedOsvService(responses), jobs=1)
    try:
        first = round.request(ResolvedDependency("Foo", Version("1.0.0")))
        # An equivalent version (PEP 440: `1.0` == `1.0.0`) reuses the
        # original answer, request and recorded version string.
        second = round.request(ResolvedDependency("foo", Version("1.0")))

        assert first is second
        assert round._service.calls == [("foo", "1.0.0")]
        checks = round.checks()
        assert checks == [service.osv.OsvCheck("foo", "1.0.0", True)]
    finally:
        round.close()


def test_audit_round_coalesces_in_flight_queries():
    key = ("foo", "1.0.0")
    scripted = ScriptedOsvService(
        {key: _r()}, blocking={key: object()}
    )
    round = OsvAuditRound(scripted, jobs=1)
    answers = []
    try:
        barrier = threading.Barrier(2)

        def requester():
            barrier.wait()
            answers.append(round.request(ResolvedDependency("foo", Version("1.0.0"))))

        threads = [threading.Thread(target=requester) for _ in range(2)]
        for thread in threads:
            thread.start()
        # Give both threads time to arrive; only one HTTP request may be sent.
        scripted._release(key)
        for thread in threads:
            thread.join(timeout=5)
            assert not thread.is_alive()

        assert scripted.calls == [key]
        assert len(answers) == 2
        assert answers[0] is answers[1]
    finally:
        round.close()


def test_audit_round_enforces_job_limit():
    keys = [("foo", "1.0.0"), ("bar", "1.0.0"), ("baz", "1.0.0")]
    responses = {key: _r() for key in keys}
    scripted = ScriptedOsvService(responses, blocking={key: object() for key in keys})
    round = OsvAuditRound(scripted, jobs=2)
    try:
        threads = [
            threading.Thread(
                target=round.request,
                args=(ResolvedDependency(name, Version("1.0.0")),),
            )
            for name, _ in keys
        ]
        for thread in threads:
            thread.start()
        # The third request must wait for a job slot even with all threads runnable.
        deadline = threading.Event()
        deadline.wait(0.3)
        assert scripted.max_in_flight <= 2
        assert len(scripted.calls) == 2

        for key in keys:
            scripted._release(key)
        for thread in threads:
            thread.join(timeout=5)
            assert not thread.is_alive()

        assert sorted(scripted.calls) == sorted(keys)
    finally:
        round.close()


def test_audit_round_checks_follow_issue_order_and_record_incompleteness():
    responses = {
        ("alpha", "1.0.0"): _r(("V-1",)),
        ("beta", "1.0.0"): _r(complete=False),
        ("beta", "1.1.0"): _r(),
    }
    round = OsvAuditRound(ScriptedOsvService(responses), jobs=1)
    try:
        round.request(ResolvedDependency("alpha", Version("1.0.0")))
        round.request(ResolvedDependency("beta", Version("1.0.0")))
        # A recheck after an incomplete initial scan is still a distinct query.
        round.request(ResolvedDependency("beta", Version("1.1.0")))

        assert round.checks() == [
            service.osv.OsvCheck("alpha", "1.0.0", True),
            service.osv.OsvCheck("beta", "1.0.0", False),
            service.osv.OsvCheck("beta", "1.1.0", True),
        ]
    finally:
        round.close()


def test_audit_round_recheck_uses_free_slot_without_waiting_on_other_packages():
    # Package A's initial scan stays blocked; package B's scan finishes and its
    # recheck must still acquire the second job slot immediately.
    blocked_key = ("slow-pkg", "1.0.0")
    fast_key = ("fast-pkg", "1.0.0")
    fast_fix_key = ("fast-pkg", "1.1.0")
    scripted = ScriptedOsvService(
        {
            blocked_key: _r(),
            fast_key: _r(("V-FAST",)),
            fast_fix_key: _r(),
        },
        blocking={blocked_key: object()},
    )
    round = OsvAuditRound(scripted, jobs=2)
    try:
        slow_started = threading.Event()

        def slow():
            slow_started.set()
            round.request(ResolvedDependency("slow-pkg", Version("1.0.0")))

        slow_thread = threading.Thread(target=slow)
        slow_thread.start()
        assert slow_started.wait(5)

        # The fast package scans and then immediately rechecks; neither needs
        # the slot occupied by the slow package.
        fast_result = round.request(ResolvedDependency("fast-pkg", Version("1.0.0")))
        assert [v.id for v in fast_result.vulns] == ["V-FAST"]
        fix_result = round.request(ResolvedDependency("fast-pkg", Version("1.1.0")))
        assert fix_result.complete is True

        scripted._release(blocked_key)
        slow_thread.join(timeout=5)
        assert not slow_thread.is_alive()

        assert scripted.max_in_flight <= 2
        assert ("fast-pkg", "1.1.0") in scripted.calls
    finally:
        round.close()


def test_audit_rounds_are_independent():
    first = OsvAuditRound(
        ScriptedOsvService({("foo", "1.0.0"): _r()}), jobs=1
    )
    second = OsvAuditRound(
        ScriptedOsvService({("foo", "1.0.0"): _r(complete=False)}), jobs=1
    )
    try:
        assert first.request(ResolvedDependency("foo", Version("1.0.0"))).complete is True
        # A new round has no shared state and queries the service again.
        assert second.request(ResolvedDependency("foo", Version("1.0.0"))).complete is False
        assert first.checks() == [service.osv.OsvCheck("foo", "1.0.0", True)]
        assert second.checks() == [service.osv.OsvCheck("foo", "1.0.0", False)]
    finally:
        first.close()
        second.close()


def test_audit_round_rejects_non_positive_jobs():
    with pytest.raises(ValueError, match="positive integer"):
        OsvAuditRound(ScriptedOsvService({}), jobs=0)


def test_audit_round_rejects_skipped_dependency():
    round = OsvAuditRound(ScriptedOsvService({}), jobs=1)
    try:
        with pytest.raises(ValueError, match="skipped dependencies"):
            round.request(service.SkippedDependency("foo", "skip-reason"))
    finally:
        round.close()


def test_audit_round_propagates_service_errors_to_all_waiters():
    class FailingOsvService(ScriptedOsvService):
        def query_complete(self, spec):
            raise service.ServiceError("boom")

    round = OsvAuditRound(FailingOsvService({}), jobs=1)
    try:
        with pytest.raises(service.ServiceError, match="boom"):
            round.request(ResolvedDependency("foo", Version("1.0.0")))
        # A later caller for the same key receives the recorded failure rather
        # than a second request or a silent empty result.
        with pytest.raises(service.ServiceError, match="boom"):
            round.request(ResolvedDependency("foo", Version("1.0.0")))
        assert round.checks() == [service.osv.OsvCheck("foo", "1.0.0", False)]
    finally:
        round.close()
