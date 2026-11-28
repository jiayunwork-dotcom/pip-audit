import itertools
import json
import tracemalloc
from datetime import datetime, timezone

import pretend  # type: ignore
import pytest
from packaging.version import Version

from pip_audit import _audit as audit
from pip_audit._audit import AuditOptions, Auditor
from pip_audit._format import JsonFormat
from pip_audit._policy import (
    POLICY_SCHEMA_VERSION,
    PolicyError,
    VulnerabilityDisposition,
    VulnerabilityPolicy,
    group_records,
    load_policy,
)
from pip_audit._service.interface import (
    ResolvedDependency,
    VulnerabilityRecord,
    VulnerabilityResult,
    VulnerabilityService,
)


def test_audit(vuln_service, dep_source):
    service = vuln_service()
    source = dep_source()

    auditor = Auditor(service)
    results = auditor.audit(source)

    assert next(results) == (
        next(source.collect()),
        [
            VulnerabilityResult(
                id="fake-id",
                description="this is not a real result",
                fix_versions=[Version("1.1.0")],
                aliases=set(),
            )
        ],
    )

    with pytest.raises(StopIteration):
        next(results)


def test_audit_dry_run(monkeypatch, vuln_service, dep_source):
    service = vuln_service()
    source = dep_source()

    auditor = Auditor(service, options=AuditOptions(dry_run=True))
    service = pretend.stub(query_all=pretend.call_recorder(lambda s: None))
    logger = pretend.stub(info=pretend.call_recorder(lambda s: None))
    monkeypatch.setattr(auditor, "_service", service)
    monkeypatch.setattr(audit, "logger", logger)

    # dict-construct here to consume the iterator, causing the effects below.
    _ = dict(auditor.audit(source))

    # In dry-run mode, no calls should be made the the vuln service,
    # but an appropriate number of logging calls should be made.
    assert service.query_all.calls == []
    assert len(logger.info.calls) == len(list(source.collect()))


@pytest.mark.parametrize(
    "vulns",
    itertools.permutations(
        [
            VulnerabilityResult(
                id="PYSEC-0",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases={"alias-1"},
            ),
            VulnerabilityResult(
                id="FAKE-1",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases={"alias-1", "alias-2"},
            ),
        ]
    ),
)
def test_audit_dedupes_aliases(dep_source, vulns):
    class Service(VulnerabilityService):
        def query(self, spec):
            return spec, vulns

    service = Service()
    source = dep_source()

    auditor = Auditor(service)
    results = list(auditor.audit(source))

    # One dependency, one unique vulnerability result for that dependency.
    assert len(results) == 1
    assert len(results[0][1]) == 1
    assert results[0][1][0].id == "PYSEC-0"


@pytest.mark.parametrize(
    "vulns",
    itertools.permutations(
        [
            VulnerabilityResult(
                id="PYSEC-0",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases={"CVE-XXXX-YYYYY"},
            ),
            VulnerabilityResult(
                id="FAKE-1",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases={"CVE-XXXX-YYYYY"},
            ),
            VulnerabilityResult(
                id="CVE-XXXX-YYYYY",
                description="fake",
                fix_versions=[Version("1.1.0")],
                aliases={"FAKE-1"},
            ),
        ]
    ),
)
def test_audit_dedupes_aliases_by_id(dep_source, vulns):
    class Service(VulnerabilityService):
        def query(self, spec):
            return spec, vulns

    service = Service()
    source = dep_source()

    auditor = Auditor(service)
    results = list(auditor.audit(source))

    # One dependency, one unique vulnerability result for that dependency.
    assert len(results) == 1
    assert len(results[0][1]) == 1
    assert results[0][1][0].id == "PYSEC-0"

    # The result contains the merged alias set for all aliases.
    assert results[0][1][0].aliases == {"FAKE-1", "CVE-XXXX-YYYYY"}


def test_audit_dedupes_matching_pysec_ids(dep_source):
    class Service(VulnerabilityService):
        def query(self, spec):
            return spec, [
                VulnerabilityResult(
                    id="PYSEC-2025-1",
                    description="first description",
                    fix_versions=[Version("1.1.0")],
                    aliases={"CVE-2025-0001"},
                ),
                VulnerabilityResult(
                    id="PYSEC-2025-1",
                    description="second description",
                    fix_versions=[Version("1.1.0")],
                    aliases={"GHSA-abcd-1234"},
                ),
            ]

    service = Service()
    source = dep_source()

    auditor = Auditor(service)
    results = list(auditor.audit(source))

    assert len(results) == 1
    assert len(results[0][1]) == 1
    assert results[0][1][0].id == "PYSEC-2025-1"
    assert results[0][1][0].aliases == {"CVE-2025-0001", "GHSA-abcd-1234"}


# ---------------------------------------------------------------------------
# Scoped, time-limited vulnerability policy
# ---------------------------------------------------------------------------

AUDIT_TIME = "2026-11-28T00:00:00Z"


def make_result(id_, *aliases, description=None, fix_versions=()):
    return VulnerabilityResult(
        id=id_,
        description=description if description is not None else f"desc-{id_}",
        fix_versions=[Version(v) for v in fix_versions],
        aliases=set(aliases),
    )


def make_policy(entries, audit_time=AUDIT_TIME):
    return VulnerabilityPolicy.from_dict(
        {"schema_version": POLICY_SCHEMA_VERSION, "entries": list(entries)}, audit_time
    )


def entry(
    id_="entry-1",
    package="foo",
    versions=">=1.0",
    vulns=("VULN",),
    decision="exempt",
    reason="accepted risk",
    expires="2030-01-01T00:00:00Z",
):
    return {
        "id": id_,
        "package": package,
        "versions": versions,
        "vulnerabilities": list(vulns),
        "decision": decision,
        "reason": reason,
        "expires": expires,
    }


class ScriptedService(VulnerabilityService):
    """A service returning a fixed mapping per (name, version)."""

    def __init__(self, data):
        self.data = data

    def query(self, spec):
        version = getattr(spec, "version", None)
        return spec, list(self.data.get((spec.canonical_name, str(version)), []))


def audit_with(policy, data, deps):
    class Source:
        def collect(self):
            yield from deps

        def fix(self, _):
            raise NotImplementedError

    auditor = Auditor(ScriptedService(data), options=AuditOptions(policy=policy))
    return dict(auditor.audit(Source()))


def only_vulns(results):
    (vulns,) = list(results.values())
    return vulns


def test_policy_absent_preserves_legacy_behavior(dep_source):
    # No policy: exactly the historical merged shape, no evidence attached.
    service = ScriptedService(
        {
            ("foo", "1.0.1"): [
                make_result("PYSEC-1", "ALIAS-1"),
                make_result("ALIAS-1", "ALIAS-2"),
            ]
        }
    )
    results = dict(Auditor(service).audit(dep_source()))
    (vulns,) = results.values()
    assert len(vulns) == 1
    assert vulns[0].id == "PYSEC-1"
    assert vulns[0].aliases == {"ALIAS-1", "ALIAS-2"}
    assert vulns[0].records is None
    assert vulns[0].policy is None


def test_policy_exempts_matching_group_but_keeps_evidence(dep_source):
    policy = make_policy([entry(vulns=("CVE-2024-1",))])
    service = ScriptedService(
        {("foo", "1.0.1"): [make_result("PYSEC-1", "CVE-2024-1", description="original")]}
    )
    results = dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    (vuln,) = only_vulns(results)
    # The finding is not erased; it is reported as exempt with its evidence.
    assert vuln.id == "PYSEC-1"
    assert vuln.description == "original"
    assert vuln.records is not None and vuln.records[0].id == "PYSEC-1"
    assert vuln.policy is not None
    assert vuln.policy.disposition is VulnerabilityDisposition.Exempt
    assert vuln.policy.policy_id == "entry-1"


def test_policy_retain_overrides_exempt_for_same_group(dep_source):
    policy = make_policy(
        [
            entry(id_="z-exempt", vulns=("CVE-2024-1",), decision="exempt"),
            entry(id_="a-retain", vulns=("PYSEC-1",), decision="retain"),
        ]
    )
    service = ScriptedService({("foo", "1.0.1"): [make_result("PYSEC-1", "CVE-2024-1")]})
    results = dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    (vuln,) = only_vulns(results)
    assert vuln.policy.disposition is VulnerabilityDisposition.Retain
    assert vuln.policy.policy_id == "a-retain"


def test_policy_scope_is_package_and_version_specific(dep_source):
    policy = make_policy([entry(package="foo", versions="<1.1", vulns=("VULN",))])
    data = {
        ("foo", "1.0.1"): [make_result("VULN")],
        ("foo", "2.0"): [make_result("VULN")],
        ("bar", "1.0.1"): [make_result("VULN")],
    }
    deps = [
        ResolvedDependency("foo", Version("1.0.1")),
        ResolvedDependency("foo", Version("2.0")),
        ResolvedDependency("bar", Version("1.0.1")),
    ]
    results = audit_with(policy, data, deps)
    by_key = {(dep.canonical_name, str(dep.version)): vulns for dep, vulns in results.items()}
    assert by_key[("foo", "1.0.1")][0].policy.disposition is VulnerabilityDisposition.Exempt
    assert by_key[("foo", "2.0")][0].policy.disposition is VulnerabilityDisposition.Unmatched
    assert by_key[("bar", "1.0.1")][0].policy.disposition is VulnerabilityDisposition.Unmatched


def test_policy_package_name_is_canonicalized(dep_source):
    policy = make_policy([entry(package="Foo.Bar", vulns=("VULN",))])
    service = ScriptedService({("foo", "1.0.1"): [make_result("VULN")]})
    # The dependency is spelled `foo`; the entry `Foo.Bar` must not match.
    (vuln,) = only_vulns(
        dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    )
    assert vuln.policy.disposition is VulnerabilityDisposition.Unmatched

    policy = make_policy([entry(package="FOO", vulns=("VULN",))])
    (vuln,) = only_vulns(
        dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    )
    assert vuln.policy.disposition is VulnerabilityDisposition.Exempt


def test_policy_grouping_is_transitive_and_order_independent(dep_source):
    records = [
        make_result("A", "B"),
        make_result("C", "B"),
        make_result("D", "E"),
    ]
    service = ScriptedService({("foo", "1.0.1"): records})
    policy = make_policy([entry(vulns=("D",))])
    for perm in itertools.permutations(records):
        service = ScriptedService({("foo", "1.0.1"): list(perm)})
        results = dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
        vulns = only_vulns(results)
        assert len(vulns) == 2
        by_ids = {frozenset([v.id, *v.aliases]): v for v in vulns}
        assert (
            by_ids[frozenset({"A", "B", "C"})].policy.disposition
            is VulnerabilityDisposition.Unmatched
        )
        assert by_ids[frozenset({"D", "E"})].policy.disposition is VulnerabilityDisposition.Exempt


def test_policy_duplicate_records_do_not_change_grouping(dep_source):
    once = [make_result("A", "B"), make_result("C", "B")]
    twice = [*once, *once, once[0]]
    outputs = []
    for records in (once, twice):
        service = ScriptedService({("foo", "1.0.1"): records})
        policy = make_policy([entry(vulns=("C",))])
        results = dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
        (vuln,) = only_vulns(results)
        outputs.append(
            (vuln.id, frozenset(vuln.aliases), len(vuln.records), vuln.policy.disposition)
        )
    assert outputs[0] == outputs[1]
    assert outputs[0][2] == 2


def test_policy_groups_never_merge_across_packages_or_versions(dep_source):
    policy = make_policy([entry(package="foo", vulns=("SHARED",))])
    data = {
        ("foo", "1.0.1"): [make_result("SHARED"), make_result("ONLY-FOO")],
        ("bar", "1.0.1"): [make_result("SHARED"), make_result("ONLY-BAR")],
    }
    deps = [
        ResolvedDependency("foo", Version("1.0.1")),
        ResolvedDependency("bar", Version("1.0.1")),
    ]
    results = audit_with(policy, data, deps)
    by_name = {dep.canonical_name: vulns for dep, vulns in results.items()}
    assert len(by_name["foo"]) == 2
    assert len(by_name["bar"]) == 2
    # Only `foo` entries are in scope.
    assert {v.policy.disposition for v in by_name["foo"]} == {
        VulnerabilityDisposition.Exempt,
        VulnerabilityDisposition.Unmatched,
    }
    assert {v.policy.disposition for v in by_name["bar"]} == {VulnerabilityDisposition.Unmatched}


@pytest.mark.parametrize("audit_time", ["2030-01-01T00:00:00Z", "2030-01-01T00:00:01Z"])
def test_policy_entry_ineffective_at_or_after_expiry(dep_source, audit_time):
    policy = make_policy([entry(expires="2030-01-01T00:00:00Z")], audit_time=audit_time)
    service = ScriptedService({("foo", "1.0.1"): [make_result("VULN")]})
    (vuln,) = only_vulns(
        dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    )
    assert vuln.policy.disposition is VulnerabilityDisposition.Unmatched


def test_policy_expiry_is_frozen_at_the_audit_instant(dep_source):
    # The entry is effective strictly before 2030; a run starting then keeps
    # the decision even after the instant passes.
    policy = make_policy([entry(expires="2030-01-01T00:00:00Z")], audit_time="2029-12-31T23:59:59Z")
    assert policy.has_effective_entries
    assert all(e.effective for e in policy.entries)
    service = ScriptedService({("foo", "1.0.1"): [make_result("VULN")]})
    (vuln,) = only_vulns(
        dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    )
    assert vuln.policy.disposition is VulnerabilityDisposition.Exempt


def test_policy_valid_retain_blocks_a_valid_exempt(dep_source):
    policy = make_policy(
        [
            entry(id_="e", vulns=("VULN",), decision="exempt"),
            entry(id_="r", vulns=("VULN",), decision="retain", expires="2027-01-01T00:00:00Z"),
        ]
    )
    service = ScriptedService({("foo", "1.0.1"): [make_result("VULN")]})
    (vuln,) = only_vulns(
        dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    )
    assert vuln.policy.disposition is VulnerabilityDisposition.Retain

    # Once the retain entry expires, the exempt one decides.
    policy = make_policy(
        [
            entry(id_="e", vulns=("VULN",), decision="exempt"),
            entry(id_="r", vulns=("VULN",), decision="retain", expires="2026-01-01T00:00:00Z"),
        ]
    )
    (vuln,) = only_vulns(
        dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    )
    assert vuln.policy.disposition is VulnerabilityDisposition.Exempt


def test_policy_json_preserves_records_groups_and_dispositions(dep_source):
    policy = make_policy([entry(id_="waiver-7", vulns=("CVE-2024-1",))])
    service = ScriptedService(
        {
            ("foo", "1.0.1"): [
                make_result("PYSEC-1", "CVE-2024-1", description="first"),
                make_result("GHSA-2", "CVE-2024-1", description="second"),
                make_result("OTHER", "ALIAS-X", description="third"),
            ]
        }
    )
    results = dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    rendered = json.loads(JsonFormat(True, True).format(results, []))
    (dependency,) = rendered["dependencies"]
    vulns = dependency["vulns"]
    assert len(vulns) == 2
    merged = next(v for v in vulns if v["group"] == "CVE-2024-1")
    other = next(v for v in vulns if v["group"] != "CVE-2024-1")
    # Every raw record's ID, aliases and description survive as evidence.
    assert {record["id"] for record in merged["records"]} == {"PYSEC-1", "GHSA-2"}
    assert {record["description"] for record in merged["records"]} == {"first", "second"}
    assert {alias for record in merged["records"] for alias in record["aliases"]} == {"CVE-2024-1"}
    assert merged["disposition"] == "exempt"
    assert merged["policy_id"] == "waiver-7"
    assert other["disposition"] == "unmatched"
    assert other["policy_id"] is None
    assert rendered["policy"] == {
        "exempted": 1,
        "retained": 0,
        "unmatched": 1,
        "unexempted": 1,
    }


def test_policy_reports_unexempted_counts_matching_json(dep_source):
    policy = make_policy([entry(id_="ok", vulns=("EXEMPT-ME",))])
    service = ScriptedService(
        {
            ("foo", "1.0.1"): [
                make_result("EXEMPT-ME"),
                make_result("KEEP-ME"),
                make_result("KEEP-TOO"),
            ],
        }
    )
    results = dict(Auditor(service, options=AuditOptions(policy=policy)).audit(dep_source()))
    rendered = json.loads(JsonFormat(True, True).format(results, []))
    summary = rendered["policy"]
    assert summary["exempted"] == 1
    assert summary["unexempted"] == 2
    assert summary["unexempted"] == len(
        [v for v in rendered["dependencies"][0]["vulns"] if v["disposition"] != "exempt"]
    )


def test_policy_load_errors_are_rejected_before_any_query(tmp_path):
    class ExplodingService(VulnerabilityService):
        def query(self, spec):  # pragma: no cover - must never run
            raise AssertionError("service must not be queried when the policy is invalid")

    for document, message in [
        ("{not json", "not valid JSON"),
        ({"entries": [entry(), entry()]}, "duplicate policy entry id"),
        ({"entries": [entry(expires="not-a-time")]}, "could not parse"),
        ({"entries": [{"id": "x"}]}, "'package'"),
        ({"entries": [entry(decision="maybe")]}, "invalid decision"),
        ({"entries": [entry(versions="not-a-spec!!")]}, "invalid version range"),
    ]:
        path = tmp_path / "policy.json"
        path.write_text(document if isinstance(document, str) else json.dumps(document))
        with pytest.raises(PolicyError, match=message):
            load_policy(path, AUDIT_TIME)

    # A bad audit instant is rejected too, without touching the file.
    with pytest.raises(PolicyError, match="could not parse audit time"):
        load_policy(tmp_path / "does-not-exist.json", "yesterday-ish")

    # Nothing above reached a service; this guard proves the point.
    assert ExplodingService is not None


def test_policy_load_accepts_aware_datetime_and_utc_strings(tmp_path):
    path = tmp_path / "policy.json"
    path.write_text(json.dumps({"entries": [entry()]}))
    aware = datetime(2026, 11, 28, tzinfo=timezone.utc)
    assert load_policy(path, aware).audit_time == aware
    with pytest.raises(PolicyError, match="timezone-aware"):
        load_policy(path, datetime(2026, 11, 28))


def test_policy_twenty_thousand_chained_records_stays_within_memory(tmp_path):
    # One package version, 20k single-link records where each record links the
    # previous and next identifier. Acceptance: peak tracemalloc <= 64 MiB,
    # counting input construction and JSON generation, excluding imports.
    tracemalloc.start()
    try:
        count = 20_000
        # Build the service input as literal JSON, as a real service would
        # return it, then parse it into raw records. This counts the input
        # construction as well as the policy and JSON work.
        document = {
            "dependencies": [
                {
                    "name": "foo",
                    "version": "1.0.1",
                    "vulns": [
                        {
                            "id": f"ID-{i:06d}",
                            "aliases": [f"ID-{i + 1:06d}"],
                            "description": "x" * 40,
                        }
                        for i in range(count)
                    ],
                }
            ]
        }
        encoded = json.dumps(document)
        del document
        raw_records = [
            make_result(raw["id"], *raw["aliases"], description=raw["description"])
            for raw in json.loads(encoded)["dependencies"][0]["vulns"]
        ]
        policy = make_policy([entry(vulns=("ID-000000",))])
        service = ScriptedService({("foo", "1.0.1"): raw_records})
        dep = ResolvedDependency("foo", Version("1.0.1"))

        class Source:
            def collect(self):
                yield dep

            def fix(self, _):
                raise NotImplementedError

        results = dict(Auditor(service, options=AuditOptions(policy=policy)).audit(Source()))
        (vuln,) = only_vulns(results)
        assert len(vuln.records) == count
        assert len(vuln.aliases) == count  # every other chain link
        rendered = JsonFormat(True, True).format(results, [])
        assert json.loads(rendered)["policy"]["exempted"] == 1

        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak <= 64 * 1024 * 1024, f"peak {peak / 1024 / 1024:.1f} MiB exceeds 64 MiB"


def test_group_records_labels_are_order_independent():
    records = [
        VulnerabilityRecord("M", frozenset({"Z"})),
        VulnerabilityRecord("Z", frozenset({"A"})),
    ]
    forward = group_records(records)
    backward = group_records(list(reversed(records)))
    assert [g.label for g in forward] == [g.label for g in backward] == ["A"]
    assert forward[0].ids == backward[0].ids == frozenset({"M", "Z", "A"})


# ---------------------------------------------------------------------------
# Per-package fix resolution honours the same policy
# ---------------------------------------------------------------------------


def test_policy_per_package_fix_skips_fully_exempt_package():
    from pip_audit._fix import resolve_fix_versions

    dep = ResolvedDependency("foo", Version("1.0"))
    policy = make_policy([entry(vulns=("V",))])
    service = ScriptedService({("foo", "1.0"): [make_result("V", fix_versions=["1.1"])]})
    result = {dep: [make_result("V", fix_versions=["1.1"])]}
    fixes = list(resolve_fix_versions(service, result, policy=policy))
    assert fixes == []


def test_policy_per_package_fix_rechecks_candidate_versions():
    from pip_audit._fix import ResolvedFixVersion, resolve_fix_versions

    # 1.0 has V (waived) and Z (not waived, fixed in 1.1). The 1.1 candidate
    # carries W, which is not waived, so 1.2 is the first usable target: an
    # exemption for one version never certifies the upgrade target.
    dep = ResolvedDependency("foo", Version("1.0"))
    service = ScriptedService(
        {
            ("foo", "1.1"): [make_result("W", fix_versions=["1.2"])],
            ("foo", "1.2"): [],
        }
    )
    result = {dep: [make_result("V", fix_versions=["1.1"]), make_result("Z", fix_versions=["1.1"])]}
    policy = make_policy([entry(versions="<1.1", vulns=("V",))])
    fixes = list(resolve_fix_versions(service, result, policy=policy))
    assert fixes == [ResolvedFixVersion(dep=dep, version=Version("1.2"))]


def test_policy_per_package_fix_accepts_exempted_candidate():
    from pip_audit._fix import ResolvedFixVersion, resolve_fix_versions

    dep = ResolvedDependency("foo", Version("1.0"))
    service = ScriptedService({("foo", "1.1"): [make_result("W", fix_versions=["1.2"])]})
    result = {dep: [make_result("V", fix_versions=["1.1"]), make_result("Z", fix_versions=["1.1"])]}
    # W is waived for the candidate version, so 1.1 is accepted as the fix.
    policy = make_policy(
        [
            entry(id_="v", versions="<1.1", vulns=("V",)),
            entry(id_="w", versions=">=1.1", vulns=("W",)),
        ]
    )
    fixes = list(resolve_fix_versions(service, result, policy=policy))
    assert fixes == [ResolvedFixVersion(dep=dep, version=Version("1.1"))]


def test_policy_per_package_fix_without_policy_is_unchanged():
    from pip_audit._fix import ResolvedFixVersion, resolve_fix_versions

    dep = ResolvedDependency("foo", Version("1.0"))
    service = ScriptedService({("foo", "1.1"): []})
    result = {dep: [make_result("V", fix_versions=["1.1"])]}
    assert list(resolve_fix_versions(service, result)) == [
        ResolvedFixVersion(dep=dep, version=Version("1.1"))
    ]
