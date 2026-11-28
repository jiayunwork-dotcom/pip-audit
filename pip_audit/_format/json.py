"""
Functionality for formatting vulnerability results as an array of JSON objects.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

import pip_audit._fix as fix
import pip_audit._service as service
from pip_audit._service.interface import VulnerabilityDisposition

from .interface import VulnerabilityFormat

if TYPE_CHECKING:
    from pip_audit._plan.planner import PlanResult


class JsonFormat(VulnerabilityFormat):
    """
    An implementation of `VulnerabilityFormat` that formats vulnerability results as an array of
    JSON objects.
    """

    def __init__(self, output_desc: bool, output_aliases: bool):
        """
        Create a new `JsonFormat`.

        `output_desc` is a flag to determine whether descriptions for each vulnerability should be
        included in the output as they can be quite long and make the output difficult to read.

        `output_aliases` is a flag to determine whether aliases (such as CVEs) for each
        vulnerability should be included in the output.
        """
        self.output_desc = output_desc
        self.output_aliases = output_aliases

    @property
    def is_manifest(self) -> bool:
        """
        See `VulnerabilityFormat.is_manifest`.
        """
        return True

    def format(
        self,
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
        fixes: list[fix.FixVersion],
        plan: PlanResult | None = None,
    ) -> str:
        """
        Returns a JSON formatted string for a given mapping of dependencies to vulnerability
        results.

        See `VulnerabilityFormat.format`.
        """
        output_json: dict[str, Any] = {
            "dependencies": [self._format_dep(dep, vulns) for dep, vulns in result.items()],
            "fixes": [self._format_fix(f) for f in fixes],
        }
        policy_summary = self._policy_summary(result)
        if policy_summary is not None:
            output_json["policy"] = policy_summary
        if plan is not None:
            output_json["plan"] = self._format_plan(plan)
        return json.dumps(output_json)

    @staticmethod
    def _policy_summary(
        result: dict[service.Dependency, list[service.VulnerabilityResult]],
    ) -> dict[str, Any] | None:
        """
        Aggregate the policy disposition of every reported group.

        Exempted groups stay in the report -- a waiver is visible as a waiver,
        never disguised as "no vulnerability found" -- and the counts make
        the CLI's unexempted total checkable against the JSON.
        """
        exempted = retained = unmatched = 0
        seen_policy = False
        for vulns in result.values():
            for vuln in vulns:
                policy = getattr(vuln, "policy", None)
                if policy is None:
                    continue
                seen_policy = True
                if policy.disposition is VulnerabilityDisposition.Exempt:
                    exempted += 1
                elif policy.disposition is VulnerabilityDisposition.Retain:
                    retained += 1
                else:
                    unmatched += 1
        if not seen_policy:
            return None
        return {
            "exempted": exempted,
            "retained": retained,
            "unmatched": unmatched,
            "unexempted": retained + unmatched,
        }

    def _format_plan(self, plan: PlanResult) -> dict[str, Any]:
        """
        Serialize the joint planning state, including the three-way status
        distinction (optimal / infeasible / inconclusive) and the public
        search statistics.
        """
        assignment = None
        if plan.assignment is not None:
            assignment = [
                {
                    "name": name,
                    "original_version": str(plan.originals[name]),
                    "planned_version": str(version),
                    "changed": plan.originals[name] != version,
                }
                for name, version in sorted(plan.assignment.items())
            ]
        return {
            "status": plan.status.value,
            "reason": plan.reason,
            "assignment": assignment,
            "changed_packages": plan.changed_packages,
            "stats": {
                "expansions": plan.stats.expansions,
                "expansion_budget": plan.stats.expansion_budget,
                "pruned_constraint": plan.stats.pruned_constraint,
                "pruned_bound": plan.stats.pruned_bound,
                "safe_candidates": plan.stats.safe_candidates,
                "excluded_unknown": plan.stats.excluded_unknown,
                "excluded_vulnerable": plan.stats.excluded_vulnerable,
                "missing_manifest_versions": plan.stats.missing_manifest_versions,
                "budget_exhausted": plan.stats.budget_exhausted,
                "incomplete_data": plan.stats.incomplete_data,
            },
        }

    def _format_dep(
        self, dep: service.Dependency, vulns: list[service.VulnerabilityResult]
    ) -> dict[str, Any]:
        if dep.is_skipped():
            dep = cast(service.SkippedDependency, dep)
            return {
                "name": dep.canonical_name,
                "skip_reason": dep.skip_reason,
            }

        dep = cast(service.ResolvedDependency, dep)
        return {
            "name": dep.canonical_name,
            "version": str(dep.version),
            "vulns": [self._format_vuln(vuln) for vuln in vulns],
        }

    def _format_vuln(self, vuln: service.VulnerabilityResult) -> dict[str, Any]:
        vuln_json: dict[str, Any] = {
            "id": vuln.id,
            "fix_versions": [str(version) for version in vuln.fix_versions],
        }
        if self.output_aliases:
            vuln_json["aliases"] = list(vuln.aliases)
        if self.output_desc:
            vuln_json["description"] = vuln.description
        # Duck-typing tolerant: results produced by third-party services or
        # test doubles may not carry the optional evidence/policy fields.
        records = getattr(vuln, "records", None)
        if records is not None:
            # Retain every raw service record as evidence, in a stable order,
            # regardless of the description/alias toggles applied above.
            vuln_json["records"] = [
                {
                    "id": record.id,
                    "aliases": sorted(record.aliases),
                    "description": record.description,
                }
                for record in sorted(records, key=lambda record: record.id)
            ]
        policy = getattr(vuln, "policy", None)
        if policy is not None:
            vuln_json["group"] = policy.group
            vuln_json["disposition"] = str(policy.disposition)
            vuln_json["policy_id"] = policy.policy_id
        return vuln_json

    def _format_fix(self, fix_version: fix.FixVersion) -> dict[str, Any]:
        if fix_version.is_skipped():
            fix_version = cast(fix.SkippedFixVersion, fix_version)
            return {
                "name": fix_version.dep.canonical_name,
                "version": str(fix_version.dep.version),
                "skip_reason": fix_version.skip_reason,
            }
        fix_version = cast(fix.ResolvedFixVersion, fix_version)
        return {
            "name": fix_version.dep.canonical_name,
            "old_version": str(fix_version.dep.version),
            "new_version": str(fix_version.version),
        }
