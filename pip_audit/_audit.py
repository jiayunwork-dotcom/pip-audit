"""
Core auditing APIs.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from dataclasses import dataclass
from typing import cast

from pip_audit._dependency_source import DependencySource
from pip_audit._policy import (
    VulnerabilityPolicy,
    group_and_classify,
    records_from_results,
)
from pip_audit._service import (
    Dependency,
    ResolvedDependency,
    VulnerabilityResult,
    VulnerabilityService,
)

logger = logging.getLogger(__name__)

__all__ = ["AuditOptions", "Auditor"]


@dataclass(frozen=True)
class AuditOptions:
    """
    Settings the control the behavior of an `Auditor` instance.
    """

    dry_run: bool = False

    policy: VulnerabilityPolicy | None = None
    """
    An audit-time-bound vulnerability policy.

    When `None` (the default) the auditor's behavior is unchanged: raw results
    are merged exactly as before and no disposition is attached. When a
    policy is supplied, each package version's raw records are grouped and
    each group receives an `exempt` / `retain` / `unmatched` decision.
    """


class Auditor:
    """
    The core class of the `pip-audit` API.

    For a given dependency source and vulnerability service, supply a mapping of dependencies to
    known vulnerabilities.
    """

    def __init__(
        self,
        service: VulnerabilityService,
        options: AuditOptions = AuditOptions(),
    ):
        """
        Create a new auditor. Auditors start with no dependencies to audit;
        each `audit` step is fed a `DependencySource`.

        The behavior of the auditor can be optionally tweaked with the `options`
        parameter.
        """
        self._service = service
        self._options = options
        self._policy = options.policy

    @property
    def policy(self) -> VulnerabilityPolicy | None:
        """The policy this auditor applies, if any."""
        return self._policy

    def audit(
        self, source: DependencySource
    ) -> Iterator[tuple[Dependency, list[VulnerabilityResult]]]:
        """
        Perform the auditing step, collecting dependencies from `source`.

        Individual vulnerability results are uniqued based on their `aliases` sets:
        any two results for the same dependency that share an alias are collapsed
        into a single result with a union of all aliases.

        `PYSEC`-identified results are given priority over other results.

        When a policy is configured, grouping is done on the raw service
        records instead (using the same ID/alias transitive-closure rule) and
        every yielded result carries its raw `records` and the group's
        `policy` decision. Exempt groups are still yielded: a waiver is
        reported as such, never disguised as "no vulnerability found".
        """
        specs = source.collect()

        if self._options.dry_run:
            # Drain the iterator in dry-run mode.
            logger.info(f"Dry run: would have audited {len(list(specs))} packages")
            yield from ()
        else:
            for dep, vulns in self._service.query_all(specs):
                if self._policy is None:
                    yield dep, self._merge_results(vulns)
                else:
                    yield dep, self._group_with_policy(dep, vulns)

    @staticmethod
    def _merge_results(vulns: list[VulnerabilityResult]) -> list[VulnerabilityResult]:
        """
        The original, policy-free merging: PYSEC first, then everything else.
        """
        unique_vulns: list[VulnerabilityResult] = []
        seen_aliases: set[str] = set()

        # First pass, add all PYSEC vulnerabilities and track their alias sets.
        for v in vulns:
            if not v.id.startswith("PYSEC"):
                continue
            _add_unique_vulnerability(unique_vulns, seen_aliases, v)

        # Second pass: add any non-PYSEC vulnerabilities.
        for v in vulns:
            _add_unique_vulnerability(unique_vulns, seen_aliases, v)
        return unique_vulns

    def _group_with_policy(
        self, dep: Dependency, vulns: list[VulnerabilityResult]
    ) -> list[VulnerabilityResult]:
        assert self._policy is not None
        if dep.is_skipped():
            return []
        resolved = cast(ResolvedDependency, dep)
        records = records_from_results(vulns)
        groups = group_and_classify(records, self._policy, resolved.name, resolved.version)
        return [group.to_result() for group in groups]


def _add_unique_vulnerability(
    unique_vulns: list[VulnerabilityResult],
    seen_aliases: set[str],
    vuln: VulnerabilityResult,
) -> None:
    """
    Add a vulnerability result, merging it with an existing alias match.
    """

    if seen_aliases.intersection(vuln.aliases | {vuln.id}):
        idx, previous = next((i, p) for (i, p) in enumerate(unique_vulns) if p.alias_of(vuln))
        unique_vulns[idx] = previous.merge_aliases(vuln)
        return

    seen_aliases.update(vuln.aliases | {vuln.id})
    unique_vulns.append(vuln)
