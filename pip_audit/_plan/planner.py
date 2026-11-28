"""
Joint fix planning over a local `VersionCatalog`.

The planner solves the following problem:

* the input *manifest* pins one concrete version for each of ``n`` packages;
* each package may have several candidate versions in the catalog;
* a combination must pick exactly one catalog version for every manifest
  package, and every *active* ``Requires-Dist`` of every picked version must
  be satisfied inside the combination (dependencies on packages outside the
  manifest are unsatisfied, and extras are never activated);
* every picked version must be fully queried and free of unignored
  vulnerabilities;
* among all safe, compatible combinations we want one that changes the
  versions of as few manifest packages as possible.

Search strategy
---------------

The search is a depth-first branch-and-bound over package/version
assignments, with these pruning mechanisms:

1. **Safety pre-filtering** — versions that are unqueried or carry an
   unignored vulnerability never enter the candidate lists.
2. **Constraint propagation (forward checking to arc-consistency fixpoint)**
   — after every assignment, candidates that cannot be supported by any
   candidate (or the fixed assignment) of another manifest package under the
   currently active requirements are removed; removal is iterated until no
   more domains shrink. Any package whose domain becomes empty makes the
   partial assignment dead, so the branch is pruned before it is expanded.
   Domain reductions are snapshotted and undone on backtracking.
3. **Branch-and-bound on changes** — the objective (number of changed
   packages) is monotone along a path. The best solution found so far is an
   upper bound; branches that already changed at least that many packages
   cannot improve it and are pruned.
4. **Original-version-first ordering** — each package's own manifest version
   is tried first, so a zero-change solution is found immediately when one
   exists, which both gives a tight bound early and makes the common case
   cheap. The most-constrained package (fewest surviving candidates) is
   expanded first.

Optimality
----------

With an unlimited budget every consistent or inconsistent leaf is reachable,
so an exhaustive search is performed: a returned combination is proven
optimal (no compatible combination changes fewer packages), and an empty
result proves that no safe compatible combination exists at all.

Missing data weakens those guarantees: an ``unknown`` version might turn out
to be safe once queried. Therefore, when any such version could still affect
the answer, the status is reported as `PlanStatus.Inconclusive` even if a
compatible combination was found (unless that combination already changes
zero packages, which no additional data can improve).

Cost
----

Worst-case cost remains exponential, ``O(product of candidate counts)``
expansions; each expansion costs roughly ``O(n^2 * d^2 * r)`` for arc
consistency (``n`` packages, ``d`` candidates per package, ``r`` active
requirements). The propagation and the change bound prune the overwhelming
majority of the theoretical tree in practice, and the expansion budget gives
the caller a hard, observable ceiling: the counter is incremented *before* a
node is expanded and the search stops as soon as the limit is reached, so the
number of expansions never exceeds the configured budget.
"""

from __future__ import annotations

import enum
import logging
from dataclasses import dataclass
from typing import cast

from packaging.utils import canonicalize_name
from packaging.version import Version

from pip_audit._plan.catalog import (
    CatalogRequirement,
    CatalogVersion,
    QueryStatus,
    VersionCatalog,
)
from pip_audit._policy import VulnerabilityPolicy, group_and_classify
from pip_audit._service.interface import ResolvedDependency, VulnerabilityRecord

logger = logging.getLogger(__name__)


class PlanStatus(enum.Enum):
    """
    The conclusiveness of a `PlanResult`.
    """

    Optimal = "optimal"
    """A safe compatible combination was found and proven change-minimal."""

    Infeasible = "infeasible"
    """No safe compatible combination exists in the catalog (fully queried)."""

    Inconclusive = "inconclusive"
    """The budget ran out or data is missing; the answer may still change."""


@dataclass(frozen=True)
class PlanStats:
    """
    Public counters describing the work done by a planning run.

    All counters are part of the documented API: callers may rely on them for
    budget accounting and observability.
    """

    expansions: int = 0
    """Number of search nodes actually expanded (budget-checked)."""

    expansion_budget: int | None = None
    """The caller-supplied expansion limit, or `None` for unlimited."""

    pruned_constraint: int = 0
    """Partial assignments abandoned because arc consistency failed."""

    pruned_bound: int = 0
    """Branches pruned by the change-count upper bound."""

    safe_candidates: int = 0
    """Total number of catalog versions passing the safety pre-filter."""

    excluded_unknown: int = 0
    """Candidate versions excluded because their query status is unknown."""

    excluded_vulnerable: int = 0
    """Candidate versions excluded because of unignored vulnerabilities."""

    missing_manifest_versions: int = 0
    """Manifest packages whose current version is absent from the catalog."""

    budget_exhausted: bool = False
    """Whether the search stopped because the expansion budget was reached."""

    incomplete_data: bool = False
    """Whether any catalog state could still change the conclusion."""


@dataclass(frozen=True)
class PlanResult:
    """
    The outcome of a joint planning run.
    """

    status: PlanStatus
    assignment: dict[str, Version] | None
    """Canonical package name -> chosen version, or `None` if nothing works."""

    originals: dict[str, Version]
    """Canonical package name -> manifest (current) version."""

    stats: PlanStats
    reason: str | None = None
    """Human-readable explanation when the result is not `PlanStatus.Optimal`."""

    @property
    def changed_packages(self) -> int:
        """Number of packages whose version differs from the manifest."""
        return len(self.changes)

    @property
    def changes(self) -> dict[str, tuple[Version, Version]]:
        """Canonical name -> (manifest version, planned version) for changes."""
        if self.assignment is None:
            return {}
        return {
            name: (self.originals[name], new)
            for name, new in self.assignment.items()
            if self.originals[name] != new
        }


@dataclass
class _PackageState:
    """Mutable bookkeeping for one manifest package during the search."""

    name: str
    original: Version
    candidates: list[CatalogVersion]
    assignment: CatalogVersion | None = None


class JointFixPlanner:
    """
    Branch-and-bound joint fix planner over a local `VersionCatalog`.
    """

    def __init__(
        self,
        catalog: VersionCatalog,
        marker_env: dict[str, str],
        *,
        ignored_vulns: set[str] | None = None,
        policy: VulnerabilityPolicy | None = None,
        expansion_budget: int | None = None,
    ) -> None:
        """
        Create a planner.

        `marker_env` is the *explicit* PEP 508 marker environment used to
        decide which ``Requires-Dist`` entries are active. It is passed
        verbatim to `packaging.markers.Marker.evaluate`; no platform
        autodetection is performed. Extras are never activated: an empty
        ``extra`` entry is forced into the environment, so marker expressions
        such as ``extra == "foo"`` always evaluate false (the user-supplied
        environment cannot enable extras).

        `ignored_vulns` uses the same ID/alias semantics as the CLI's
        ``--ignore-vuln`` option and is applied first. `policy`, when given,
        is then applied per candidate version: each candidate's raw records
        are grouped and a group blocks the candidate unless an effective
        ``exempt`` entry accepts it. A `retain` or unmatched group blocks
        just like it would without a policy, so waiving the manifest version
        never waives a candidate. `expansion_budget`, when set, limits the
        number of search-node (version-binding) expansions; the actual count
        is exposed on the returned `PlanStats` and can never exceed the
        limit.
        """
        if expansion_budget is not None and expansion_budget < 0:
            raise ValueError("expansion_budget must be non-negative or None")
        self._catalog = catalog
        # Force extras off regardless of what the caller supplied.
        env = dict(marker_env)
        env["extra"] = ""
        self._marker_env = env
        self._ignored = set(ignored_vulns or ())
        self._policy = policy
        self._budget = expansion_budget

        # Mutable counters; copied into an immutable PlanStats at the end.
        self._expansions = 0
        self._pruned_constraint = 0
        self._pruned_bound = 0
        self._safe_candidates = 0
        self._excluded_unknown = 0
        self._excluded_vulnerable = 0
        self._missing_manifest = 0
        self._budget_exhausted = False
        self._incomplete = False

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def plan(self, manifest: list[ResolvedDependency]) -> PlanResult:
        """
        Search for a change-minimal safe combination covering `manifest`.

        Every manifest package must be present in the catalog. The manifest
        itself may contain duplicate entries for the same package; the first
        occurrence determines the original version.
        """
        states = self._build_states(manifest)
        originals = {state.name: state.original for state in states or ()}
        if states is None:
            # A manifest package is entirely missing from the catalog: no
            # combination can cover it, and the missing data is precisely why
            # infeasibility cannot be asserted.
            self._incomplete = True
            return self._result(
                PlanStatus.Inconclusive,
                None,
                originals,
                "one or more manifest packages are absent from the version catalog",
            )

        if any(not state.candidates for state in states):
            # Every candidate of at least one package was excluded by the
            # safety filter. Whether that is a hard infeasibility depends on
            # whether the excluded versions were merely unqueried.
            status = PlanStatus.Infeasible if not self._incomplete else PlanStatus.Inconclusive
            return self._result(
                status,
                None,
                originals,
                "at least one package has no safe (fully queried, vulnerability-free) version",
            )

        if not self._arc_consistent(states):
            self._pruned_constraint += 1
            status = PlanStatus.Infeasible if not self._incomplete else PlanStatus.Inconclusive
            return self._result(
                status,
                None,
                originals,
                "no dependency-compatible combination exists in the catalog",
            )

        # Fast path: if keeping every manifest version is itself safe and
        # compatible, the zero-change combination is globally optimal (the
        # objective cannot go below zero). This is established without
        # spending any expansions, so it holds even under a zero budget.
        zero_change = self._try_zero_change(states)
        if zero_change is not None:
            return self._result(PlanStatus.Optimal, zero_change, originals, None)

        incumbent: tuple[int, dict[str, CatalogVersion]] | None = None
        incumbent = self._search(states, 0, incumbent)

        if incumbent is not None:
            assignment = {name: entry.version for name, entry in incumbent[1].items()}
            # A zero-change result cannot be improved by any further search
            # or additional query data. Otherwise optimality requires both a
            # complete search (no budget cutoff) and complete query data.
            if incumbent[0] == 0:
                return self._result(PlanStatus.Optimal, assignment, originals, None)
            if self._budget_exhausted:
                return self._result(
                    PlanStatus.Inconclusive,
                    assignment,
                    originals,
                    f"expansion budget of {self._budget} exhausted before the search completed; "
                    "the attached combination is a candidate, not a proven optimum",
                )
            if self._incomplete:
                return self._result(
                    PlanStatus.Inconclusive,
                    assignment,
                    originals,
                    "a compatible combination was found, but unqueried catalog versions could "
                    "yield fewer changes",
                )
            return self._result(PlanStatus.Optimal, assignment, originals, None)

        if self._budget_exhausted or self._incomplete:
            reason = None
            if self._budget_exhausted:
                reason = f"expansion budget of {self._budget} exhausted before the search completed"
            return self._result(PlanStatus.Inconclusive, None, originals, reason)
        return self._result(
            PlanStatus.Infeasible,
            None,
            originals,
            "exhaustive search found no safe, dependency-compatible combination",
        )

    # ------------------------------------------------------------------
    # Setup and filtering
    # ------------------------------------------------------------------

    def _build_states(self, manifest: list[ResolvedDependency]) -> list[_PackageState] | None:
        states: list[_PackageState] = []
        seen: set[str] = set()
        for dep in manifest:
            name = canonicalize_name(dep.name)
            if name in seen:
                continue
            seen.add(name)
            package = self._catalog.get_package(name)
            if package is None:
                self._missing_manifest += 1
                logger.debug("manifest package %s is not present in the catalog", name)
                continue
            safe: list[CatalogVersion] = []
            for entry in package.versions:
                if not entry.is_queried:
                    self._excluded_unknown += 1
                    # Unqueried versions might become usable later; remember
                    # that the catalog cannot support a definitive answer.
                    if entry.query_status is QueryStatus.Unknown:
                        self._incomplete = True
                    continue
                if self._entry_blocked(name, entry):
                    self._excluded_vulnerable += 1
                    continue
                safe.append(entry)
                self._safe_candidates += 1
            # Try the manifest's own version first (when safe) to find a
            # zero-change incumbent as quickly as possible, then the rest in
            # catalog order.
            safe.sort(key=lambda entry: entry.version != dep.version)
            states.append(_PackageState(name=name, original=dep.version, candidates=safe))
        if self._missing_manifest:
            return None
        return states

    def _entry_blocked(self, package: str, entry: CatalogVersion) -> bool:
        """
        Whether a catalog version must be excluded by the safety rule.

        Raw records are grouped first (the same ID/alias transitive closure
        the auditor uses), so ignoring is applied to whole vulnerability
        groups: an ignored ID that names any member removes the entire group,
        mirroring the CLI's post-audit filtering exactly. Every remaining
        group blocks the version unless an effective ``exempt`` policy entry
        accepts it. This is evaluated per candidate version, so an exemption
        for the manifest version has no effect on other versions of the same
        package.
        """
        records = [
            VulnerabilityRecord(id=vuln.id, aliases=vuln.aliases) for vuln in entry.vulnerabilities
        ]
        if not records:
            return False
        if self._policy is None and not self._ignored:
            return True
        groups = group_and_classify(records, self._policy, package, entry.version)
        for group in groups:
            if not self._ignored.isdisjoint(group.ids):
                # The entire group was ignored by ID or alias.
                continue
            if group.is_blocking:
                return True
        return False

    # ------------------------------------------------------------------
    # Search
    # ------------------------------------------------------------------

    def _try_zero_change(self, states: list[_PackageState]) -> dict[str, Version] | None:
        """
        Check whether every package can keep its manifest version.

        Temporarily assigns each state's original version (when it survived
        the safety filter) and verifies arc consistency of the resulting
        full assignment. Domain reductions are undone afterwards. Returns
        the assignment when compatible, otherwise `None`.
        """
        chosen: dict[str, CatalogVersion] = {}
        for state in states:
            own = next(
                (c for c in state.candidates if c.version == state.original),
                None,
            )
            if own is None:
                return None
            chosen[state.name] = own

        snapshot = {s.name: list(s.candidates) for s in states}
        for state in states:
            state.assignment = chosen[state.name]
        try:
            consistent = self._arc_consistent(states)
        finally:
            for state in states:
                state.assignment = None
                state.candidates = snapshot[state.name]
        if not consistent:
            return None
        return {name: entry.version for name, entry in chosen.items()}

    def _search(
        self,
        states: list[_PackageState],
        changes: int,
        incumbent: tuple[int, dict[str, CatalogVersion]] | None,
    ) -> tuple[int, dict[str, CatalogVersion]] | None:
        unassigned = [s for s in states if s.assignment is None]
        if not unassigned:
            if incumbent is None or changes < incumbent[0]:
                # At a leaf every package is assigned; assert so for the
                # type checker without changing the runtime behavior.
                return changes, {s.name: cast(CatalogVersion, s.assignment) for s in states}
            return incumbent

        # Bound: cannot improve on the incumbent.
        if incumbent is not None and changes >= incumbent[0]:
            self._pruned_bound += 1
            return incumbent

        # MRV: expand the package with the fewest surviving candidates first.
        # `min` is stable, so ties keep the deterministic manifest order.
        variable = min(unassigned, key=lambda s: len(s.candidates))

        for entry in variable.candidates:
            # Budget accounting happens before the node is expanded, so the
            # total number of expansions can never pass the limit.
            if self._budget is not None and self._expansions >= self._budget:
                self._budget_exhausted = True
                return incumbent
            self._expansions += 1

            next_changes = changes + (entry.version != variable.original)
            if incumbent is not None and next_changes >= incumbent[0]:
                # Even a best-case completion of this branch cannot beat the
                # incumbent; remaining candidates change this package too, so
                # stop exploring this variable.
                self._pruned_bound += 1
                return incumbent

            variable.assignment = entry
            # Arc consistency shrinks unassigned domains destructively;
            # snapshot them so the reductions can be undone on backtracking.
            snapshot = {s.name: list(s.candidates) for s in states if s.assignment is None}
            if self._arc_consistent(states):
                incumbent = self._search(states, next_changes, incumbent)
            else:
                self._pruned_constraint += 1
            for state in states:
                if state.assignment is None and state.name in snapshot:
                    state.candidates = snapshot[state.name]
            variable.assignment = None

            if incumbent is not None and incumbent[0] == 0:
                # Zero changes is the global optimum; no branch can do better.
                return incumbent
            if self._budget_exhausted:
                return incumbent
        return incumbent

    # ------------------------------------------------------------------
    # Constraint propagation
    # ------------------------------------------------------------------

    def _arc_consistent(self, states: list[_PackageState]) -> bool:
        """
        Reduce domains to an arc-consistency fixpoint.

        For every package, candidates whose active requirements cannot be
        met by any surviving candidate (or fixed assignment) of another
        package are removed; this is repeated until no domain changes.
        Requirements pointing outside the manifest are unsatisfiable by
        construction, so such candidates are always removed.
        """
        by_name = {s.name: s for s in states}
        while True:
            changed = False
            for state in states:
                if state.assignment is not None:
                    if not self._entry_supported(state.assignment, by_name):
                        return False
                    continue
                surviving = [
                    entry for entry in state.candidates if self._entry_supported(entry, by_name)
                ]
                if not surviving:
                    return False
                if len(surviving) != len(state.candidates):
                    state.candidates = surviving
                    changed = True
            if not changed:
                return True

    def _entry_supported(
        self,
        entry: CatalogVersion,
        by_name: dict[str, _PackageState],
    ) -> bool:
        """
        Whether all active requirements of `entry` can be satisfied by the
        current domains (assignments or candidate lists) of the other
        manifest packages.
        """
        for requirement in entry.requires_dist:
            if not self._is_active(requirement):
                continue
            target = by_name.get(requirement.name)
            if target is None:
                # Dependencies on packages outside the manifest cannot be
                # satisfied by the combination.
                return False
            target_domain = (
                [target.assignment] if target.assignment is not None else target.candidates
            )
            if not any(
                requirement.specifier.contains(candidate.version, prereleases=True)
                for candidate in target_domain
            ):
                return False
        return True

    def _is_active(self, requirement: CatalogRequirement) -> bool:
        """
        Evaluate a requirement's marker against the explicit environment.

        Extras are never activated, so any ``extra`` marker evaluates false.
        A requirement without a marker is always active.
        """
        if requirement.marker is None:
            return True
        return bool(requirement.marker.evaluate(self._marker_env))

    # ------------------------------------------------------------------
    # Result construction
    # ------------------------------------------------------------------

    def _result(
        self,
        status: PlanStatus,
        assignment: dict[str, Version] | None,
        originals: dict[str, Version],
        reason: str | None,
    ) -> PlanResult:
        stats = PlanStats(
            expansions=self._expansions,
            expansion_budget=self._budget,
            pruned_constraint=self._pruned_constraint,
            pruned_bound=self._pruned_bound,
            safe_candidates=self._safe_candidates,
            excluded_unknown=self._excluded_unknown,
            excluded_vulnerable=self._excluded_vulnerable,
            missing_manifest_versions=self._missing_manifest,
            budget_exhausted=self._budget_exhausted,
            incomplete_data=self._incomplete,
        )
        return PlanResult(
            status=status,
            assignment=assignment,
            originals=originals,
            stats=stats,
            reason=reason,
        )
