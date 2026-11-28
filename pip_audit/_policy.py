"""
Scoped, time-limited vulnerability policy for `pip-audit`.

A policy is an optional local JSON document. When it is enabled, every
vulnerability *group* for a package version is classified as either accepted
(``exempt``) or kept as a finding (``retain``); when it is disabled, the
original behavior of every caller is preserved exactly.

Design notes
------------

*Vulnerability identity.* A vulnerability is not a single raw record: several
records may describe the same problem under different IDs. For one package
version, two raw records belong to the same group iff their ID/alias sets
intersect; groups are the transitive closure of that relation. Grouping is
computed per package version and never across packages or versions.

*Policy indexing.* Entries are indexed by canonical package name at load time,
so evaluating a group is a dictionary lookup followed by a scan of only that
package's entries. Pre-computing the index costs one set/frozenset per entry
(the parsed PEP 440 specifier) and nothing per vulnerability record; grouping
is done on demand, per package version, so the raw evidence is available while
a group is judged and never duplicated into a second, global structure. The
alternative -- pre-grouping every catalog version at load time -- spends memory
proportional to the whole catalog and can still be wrong for services that
return different data per query.

*Determinism.* Group labels are the lexicographically smallest ID of the
group, and entries are sorted by ID, so reordering or duplicating raw records
cannot change grouping or disposition. Within one package version, a
determinively chosen decisive entry is used: any effective ``retain`` entry
wins over ``exempt`` (a waiver can never override a hold), and among entries
of the winning disposition the one with the smallest ID is decisive.

*Time.* The audit instant is supplied by the caller. An entry is effective
when ``audit_time < expires``; effectiveness is decided once, when the policy
is bound to the audit instant, so later wall-clock progress cannot change a
run's decisions.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from pip_audit._service.interface import (
    PolicyMatch,
    VulnerabilityDisposition,
    VulnerabilityRecord,
    VulnerabilityResult,
    _id_comparison_key,
)

POLICY_SCHEMA_VERSION = 1


class PolicyError(Exception):
    """
    Raised when a policy document is missing, unreadable or malformed, or
    when the audit instant cannot be parsed.

    Loading and binding happen before any vulnerability service is contacted
    or any fix is executed, so a bad policy never degrades into a
    policy-free run.
    """

    pass


def parse_audit_time(raw: str | datetime) -> datetime:
    """
    Normalize a caller-supplied audit instant to an aware UTC `datetime`.

    Strings must be RFC 3339 / ISO 8601. A string without an offset is
    interpreted as UTC; a `datetime` without a timezone is rejected, since a
    naive instant is ambiguous and would make expiry decisions depend on the
    host's local time.
    """
    if isinstance(raw, datetime):
        if raw.tzinfo is None:
            raise PolicyError("audit time must be timezone-aware; naive datetimes are ambiguous")
        return raw.astimezone(timezone.utc)

    if not isinstance(raw, str) or not raw:
        raise PolicyError(f"audit time must be a non-empty string, got {raw!r}")

    text = raw.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as e:
        raise PolicyError(f"could not parse audit time {raw!r}: {e}") from e
    if parsed.tzinfo is None:
        # An explicit string is taken as UTC, matching the policy file's
        # documented (and example) convention.
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_expires(raw: Any, policy_id: str) -> datetime:
    if not isinstance(raw, str) or not raw:
        raise PolicyError(f"policy {policy_id!r}: 'expires' must be a non-empty RFC 3339 string")
    try:
        # `parse_audit_time` already turns naive strings into UTC; expiry
        # timestamps use exactly the same convention.
        return parse_audit_time(raw)
    except PolicyError as e:
        raise PolicyError(f"policy {policy_id!r}: {e}") from e


@dataclass(frozen=True)
class PolicyEntry:
    """
    One parsed policy entry.

    `specifier` is the parsed PEP 440 version range and `expires` an aware UTC
    instant. `effective` is decided at load time from the caller's audit
    instant, so a run's decisions are frozen.
    """

    id: str
    package: str
    """PEP 503-canonicalized package name."""

    specifier: SpecifierSet
    vulnerability_ids: frozenset[str]
    decision: VulnerabilityDisposition
    reason: str
    expires: datetime
    effective: bool

    def covers(self, version: Version) -> bool:
        """Whether `version` falls inside this entry's range."""
        return self.specifier.contains(version, prereleases=True)

    def matches_ids(self, ids: frozenset[str]) -> bool:
        """
        Whether any of `ids` (a group's ID/alias union) is named by this entry.

        Names are compared case-insensitively, matching how advisory IDs are
        conventionally written. No temporary set is built, so a group with
        tens of thousands of chained IDs costs only a scan.
        """
        return any(id_.upper() in self.vulnerability_ids for id_ in ids)


@dataclass(frozen=True)
class VulnerabilityPolicy:
    """
    A parsed, audit-time-bound policy.

    Construct one with `load_policy` (from a file) or `from_dict`; construct
    `None` instead to keep the policy-free behavior.
    """

    entries: tuple[PolicyEntry, ...]
    audit_time: datetime
    schema_version: int = POLICY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        """Build the by-package index used for evaluation."""

        index: dict[str, list[PolicyEntry]] = {}
        for entry in self.entries:
            index.setdefault(entry.package, []).append(entry)
        # The index is derived data; store it without participating in
        # equality/hashing so two identically-parsed policies compare equal.
        object.__setattr__(self, "_by_package", index)

    _by_package: dict[str, list[PolicyEntry]] = field(
        init=False, repr=False, compare=False, default_factory=dict
    )

    @property
    def has_effective_entries(self) -> bool:
        """Whether at least one entry is effective at the bound audit time."""
        return any(entry.effective for entry in self.entries)

    def entries_for(self, package: str) -> Sequence[PolicyEntry]:
        """Return the entries that name `package` (canonicalized lookup)."""
        return self._by_package.get(canonicalize_name(package), ())

    def evaluate(
        self,
        package: str,
        version: Version,
        ids: frozenset[str],
    ) -> tuple[VulnerabilityDisposition, str | None]:
        """
        Decide the disposition of one vulnerability group.

        Only entries for this package whose range contains `version`, that are
        effective at the bound audit instant and that name at least one of the
        group's IDs can influence the decision. Any effective ``retain`` entry
        blocks; otherwise an effective ``exempt`` entry accepts; otherwise the
        group is unmatched and keeps its default (finding) status.
        """
        matching = [
            entry
            for entry in self.entries_for(package)
            if entry.effective and entry.covers(version) and entry.matches_ids(ids)
        ]
        retains = [entry for entry in matching if entry.decision is VulnerabilityDisposition.Retain]
        if retains:
            decisive = min(retains, key=lambda entry: entry.id)
            return VulnerabilityDisposition.Retain, decisive.id
        exempts = [entry for entry in matching if entry.decision is VulnerabilityDisposition.Exempt]
        if exempts:
            decisive = min(exempts, key=lambda entry: entry.id)
            return VulnerabilityDisposition.Exempt, decisive.id
        return VulnerabilityDisposition.Unmatched, None

    @classmethod
    def from_dict(cls, raw: dict[str, Any], audit_time: str | datetime) -> VulnerabilityPolicy:
        """
        Parse and validate a policy document, binding it to `audit_time`.

        Raises `PolicyError` on any structural problem, including duplicate
        entry IDs and unparsable timestamps. Because the document is fully
        validated here, callers reject bad policies before contacting a
        vulnerability service.
        """
        instant = parse_audit_time(audit_time)
        if not isinstance(raw, dict):
            raise PolicyError(f"policy document must be a JSON object, got {type(raw).__name__}")
        schema_version = raw.get("schema_version", POLICY_SCHEMA_VERSION)
        if schema_version != POLICY_SCHEMA_VERSION:
            raise PolicyError(
                f"unsupported policy schema_version {schema_version!r}; "
                f"this pip-audit supports {POLICY_SCHEMA_VERSION}"
            )
        raw_entries = raw.get("entries")
        if not isinstance(raw_entries, list):
            raise PolicyError("policy document must contain an 'entries' array")

        entries: list[PolicyEntry] = []
        seen_ids: set[str] = set()
        for raw_entry in raw_entries:
            entry = cls._parse_entry(raw_entry, instant)
            if entry.id in seen_ids:
                raise PolicyError(f"duplicate policy entry id {entry.id!r}")
            seen_ids.add(entry.id)
            entries.append(entry)
        # A stable order keeps evaluation and reporting deterministic.
        entries.sort(key=lambda entry: entry.id)
        return cls(entries=tuple(entries), audit_time=instant, schema_version=schema_version)

    @staticmethod
    def _parse_entry(raw: Any, instant: datetime) -> PolicyEntry:
        if not isinstance(raw, dict):
            raise PolicyError(f"policy entry must be an object, got {type(raw).__name__}")

        entry_id = raw.get("id")
        if not isinstance(entry_id, str) or not entry_id:
            raise PolicyError(f"policy entry is missing a non-empty string 'id': {raw!r}")

        package = raw.get("package")
        if not isinstance(package, str) or not package:
            raise PolicyError(f"policy {entry_id!r}: 'package' must be a non-empty string")

        raw_specifier = raw.get("versions")
        if not isinstance(raw_specifier, str):
            raise PolicyError(f"policy {entry_id!r}: 'versions' must be a PEP 440 string")
        try:
            specifier = SpecifierSet(raw_specifier)
        except InvalidSpecifier as e:
            raise PolicyError(f"policy {entry_id!r}: invalid version range: {e}") from e

        raw_vulns = raw.get("vulnerabilities")
        if (
            not isinstance(raw_vulns, list)
            or not raw_vulns
            or not all(isinstance(v, str) and v for v in raw_vulns)
        ):
            raise PolicyError(
                f"policy {entry_id!r}: 'vulnerabilities' must be a non-empty list of strings"
            )
        vulnerability_ids = frozenset(v.upper() for v in raw_vulns)

        raw_decision = raw.get("decision")
        if not isinstance(raw_decision, str):
            raise PolicyError(f"policy {entry_id!r}: 'decision' must be a string")
        try:
            decision = VulnerabilityDisposition(raw_decision)
        except ValueError as e:
            raise PolicyError(
                f"policy {entry_id!r}: invalid decision {raw_decision!r}; expected 'exempt' "
                "or 'retain'"
            ) from e
        if decision not in (
            VulnerabilityDisposition.Exempt,
            VulnerabilityDisposition.Retain,
        ):
            raise PolicyError(
                f"policy {entry_id!r}: invalid decision {raw_decision!r}; expected 'exempt' "
                "or 'retain'"
            )

        reason = raw.get("reason")
        if not isinstance(reason, str):
            raise PolicyError(f"policy {entry_id!r}: 'reason' must be a string")

        expires = _parse_expires(raw.get("expires"), entry_id)

        return PolicyEntry(
            id=entry_id,
            package=canonicalize_name(package),
            specifier=specifier,
            vulnerability_ids=vulnerability_ids,
            decision=decision,
            reason=reason,
            expires=expires,
            # Strictly before the expiry instant; at and after it the entry is
            # no longer effective. Decided once, from the bound audit instant.
            effective=instant < expires,
        )


def load_policy(
    path: str | Path,
    audit_time: str | datetime,
) -> VulnerabilityPolicy:
    """
    Load, validate and time-bind a policy from a local JSON file.

    Raises `PolicyError` if the file cannot be read, is not valid JSON, does
    not conform to the schema, or if `audit_time` cannot be parsed.
    """
    # Parse the instant first: a bad clock must be rejected even if the file
    # itself would also fail, and vice versa it must not mask a bad file.
    instant = parse_audit_time(audit_time)
    path = Path(path)
    try:
        with path.open("r", encoding="utf-8") as io:
            raw = json.load(io)
    except OSError as e:
        raise PolicyError(f"could not read policy {path}: {e}") from e
    except json.JSONDecodeError as e:
        raise PolicyError(f"policy {path} is not valid JSON: {e}") from e
    return VulnerabilityPolicy.from_dict(raw, instant)


# ---------------------------------------------------------------------------
# Grouping raw records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VulnerabilityGroup:
    """
    One vulnerability for a single package version, formed from raw records.

    `records` preserves the original, unmerged evidence; `ids` is the union of
    every record's ID and aliases; `label` is the lexicographically smallest
    ID, a stable name independent of record order; and `decision` is the
    policy disposition attached to the whole group.
    """

    label: str
    ids: frozenset[str]
    records: tuple[VulnerabilityRecord, ...]
    decision: VulnerabilityDisposition
    policy_id: str | None = None

    @property
    def is_exempt(self) -> bool:
        """Whether the group was accepted by an effective ``exempt`` entry."""
        return self.decision is VulnerabilityDisposition.Exempt

    @property
    def disposition(self) -> VulnerabilityDisposition:
        """Alias for `decision`, matching the JSON field name."""
        return self.decision

    @property
    def is_retained(self) -> bool:
        """Whether the group must remain a finding."""
        return self.decision is VulnerabilityDisposition.Retain

    @property
    def is_blocking(self) -> bool:
        """
        Whether this group keeps a package version unsafe.

        Only an effective ``exempt`` decision removes the group from the
        safety requirement; ``retain`` and ``unmatched`` both block, so the
        absence of a policy and a policy that says nothing about a group
        behave the same.
        """
        return not self.is_exempt

    def primary_record(self) -> VulnerabilityRecord:
        """The record whose ID equals the group label (deterministic choice)."""
        for record in self.records:
            if record.id == self.label:
                return record
        return self.records[0]

    @property
    def representative_id(self) -> str:
        """
        The ID used when rendering this group as a single result.

        This preserves pip-audit's historical priority (PYSEC, then CVE, then
        everything else), with a lexical tie-break so the choice is stable
        under record reordering.
        """
        return min(self.ids, key=lambda id_: (_id_comparison_key(id_), id_))

    def merged_aliases(self) -> set[str]:
        """
        The group's identifiers other than the representative ID.

        Both raw aliases and the primary IDs of the other merged records are
        included, so the rendered summary is lossless even though the full
        evidence lives in `records`.
        """
        representative = self.representative_id
        aliases = {alias for record in self.records for alias in record.aliases}
        aliases.update(self.ids)
        aliases.discard(representative)
        return aliases

    def merged_fix_versions(self) -> list[Version]:
        """The deduplicated, sorted union of every record's fix versions."""
        return sorted({version for record in self.records for version in record.fix_versions})

    def merged_published(self) -> datetime | None:
        """The earliest publication time known for the group, if any."""
        published = [record.published for record in self.records if record.published is not None]
        return min(published) if published else None

    def to_result(self) -> VulnerabilityResult:
        """
        Render this group as a `VulnerabilityResult` for existing consumers.

        The representative ID and merged aliases follow the historical shape;
        the description comes from the representative record, and fix versions
        are the union across records. Raw evidence and the policy decision
        ride along in the `records`/`policy` fields.
        """
        representative = self.representative_id
        primary = next(
            (record for record in self.records if record.id == representative),
            self.records[0],
        )
        return VulnerabilityResult(
            id=cast(Any, representative),
            description=primary.description,
            fix_versions=self.merged_fix_versions(),
            aliases=cast(Any, self.merged_aliases()),
            published=self.merged_published(),
            records=self.records,
            policy=PolicyMatch(
                group=self.label, disposition=self.decision, policy_id=self.policy_id
            ),
        )


def _iter_ids(record: VulnerabilityRecord) -> Iterable[str]:
    yield record.id
    yield from record.aliases


def group_records(records: Sequence[VulnerabilityRecord]) -> list[VulnerabilityGroup]:
    """
    Merge raw records for one package version into vulnerability groups.

    Two records are connected when their ``{id} | aliases`` sets intersect;
    groups are connected components of that relation, so a chain of records
    linking ``A-B`` and ``B-C`` yields a single ``{A, B, C}`` group. Records
    are deduplicated on ``(id, aliases)`` so a service returning the same
    record twice cannot produce duplicate groups. The result is sorted by
    label, making it invariant under the order of the input.

    The connected components are computed with a union-find over record
    indices (near-linear time and one integer per record), then every record
    is visited once to build its group. No intermediate per-ID record copies
    are made, which keeps peak memory linear in the input.
    """
    unique: list[VulnerabilityRecord] = []
    seen_records: set[tuple[str, frozenset[str]]] = set()
    for record in records:
        key = (record.id, record.aliases)
        if key in seen_records:
            continue
        seen_records.add(key)
        unique.append(record)
    del seen_records

    parent = list(range(len(unique)))

    def find(index: int) -> int:
        """Return the root of `index`, compressing the path on the way."""
        root = index
        while parent[root] != root:
            root = parent[root]
        # Path compression, iteratively to avoid recursion limits.
        while parent[index] != root:
            parent[index], index = root, parent[index]
        return root

    # First record index seen for each identifier; a later record linking to
    # the same identifier is unioned with it.
    owner: dict[str, int] = {}
    for record_index, record in enumerate(unique):
        for id_ in _iter_ids(record):
            other = owner.get(id_)
            if other is None:
                owner[id_] = record_index
            else:
                root_a, root_b = find(record_index), find(other)
                if root_a != root_b:
                    # Always attach the larger root to the smaller; any stable
                    # rule works, the label is chosen independently below.
                    if root_a < root_b:
                        parent[root_b] = root_a
                    else:
                        parent[root_a] = root_b
    del owner

    members: dict[int, list[int]] = {}
    for record_index in range(len(unique)):
        members.setdefault(find(record_index), []).append(record_index)

    groups: list[VulnerabilityGroup] = []
    for indices in members.values():
        component_records = [unique[i] for i in indices]
        ids: set[str] = set()
        for record in component_records:
            ids.update(_iter_ids(record))
        # Sort evidence deterministically, independent of input order.
        component_records.sort(key=lambda record: (record.id, sorted(record.aliases)))
        groups.append(
            VulnerabilityGroup(
                label=min(ids),
                ids=frozenset(ids),
                records=tuple(component_records),
                decision=VulnerabilityDisposition.Unmatched,
            )
        )
    groups.sort(key=lambda group: group.label)
    return groups


def group_and_classify(
    records: Sequence[VulnerabilityRecord],
    policy: VulnerabilityPolicy | None,
    package: str,
    version: Version,
) -> list[VulnerabilityGroup]:
    """
    Group raw records and attach the policy disposition of each group.

    With `policy=None` every group is `Unmatched`, which is exactly the
    default "everything is a finding" behavior.
    """
    groups = group_records(records)
    if policy is None:
        return groups
    classified: list[VulnerabilityGroup] = []
    for group in groups:
        decision, policy_id = policy.evaluate(package, version, group.ids)
        classified.append(
            VulnerabilityGroup(
                label=group.label,
                ids=group.ids,
                records=group.records,
                decision=decision,
                policy_id=policy_id,
            )
        )
    return classified


def records_from_results(results: Iterable[VulnerabilityResult]) -> list[VulnerabilityRecord]:
    """
    Recover raw records from `VulnerabilityResult` objects.

    Results that carry explicit `records` contribute those (the merged result
    is already represented by them); results without evidence contribute a
    single synthesized record. The latter lets a policy be applied to results
    produced before this feature existed, at the cost of losing aliases that
    were already merged away.
    """
    records: list[VulnerabilityRecord] = []
    for result in results:
        if result.records is not None:
            records.extend(result.records)
        else:
            records.append(
                VulnerabilityRecord(
                    id=str(result.id),
                    aliases=frozenset(str(alias) for alias in result.aliases),
                    description=result.description,
                    fix_versions=tuple(result.fix_versions),
                    published=result.published,
                )
            )
    return records
