"""
JSON reporting of the joint planning state.
"""

from __future__ import annotations

import json

from packaging.version import Version

import pip_audit._format as format
import pip_audit._service as service
from pip_audit._plan.planner import PlanResult, PlanStats, PlanStatus


def _vuln_data():
    foo = service.ResolvedDependency(name="foo", version=Version("1.0"))
    return {
        foo: [
            service.VulnerabilityResult(
                id="VULN-0",
                description="a vulnerability",
                fix_versions=[Version("1.1")],
                aliases={"CVE-0"},
            )
        ]
    }


def _plan(status=PlanStatus.Optimal, assignment=None, originals=None, reason=None):
    return PlanResult(
        status=status,
        assignment=assignment,
        originals=originals or {},
        stats=PlanStats(
            expansions=3,
            expansion_budget=10,
            pruned_constraint=2,
            pruned_bound=1,
            safe_candidates=4,
            excluded_unknown=1,
            excluded_vulnerable=2,
            missing_manifest_versions=0,
            budget_exhausted=False,
            incomplete_data=(status is PlanStatus.Inconclusive),
        ),
        reason=reason,
    )


def test_json_without_plan_keeps_original_shape():
    rendered = json.loads(format.JsonFormat(True, True).format(_vuln_data(), []))
    assert set(rendered) == {"dependencies", "fixes"}


def test_json_optimal_plan_block():
    plan = _plan(
        assignment={"alpha": Version("1.1.0"), "beta": Version("2.1.0")},
        originals={"alpha": Version("1.0.0"), "beta": Version("2.1.0")},
    )
    rendered = json.loads(format.JsonFormat(True, True).format({}, [], plan))
    block = rendered["plan"]
    assert block["status"] == "optimal"
    assert block["reason"] is None
    assert block["changed_packages"] == 1
    entries = {entry["name"]: entry for entry in block["assignment"]}
    assert entries["alpha"] == {
        "name": "alpha",
        "original_version": "1.0.0",
        "planned_version": "1.1.0",
        "changed": True,
    }
    assert entries["beta"]["changed"] is False
    stats = block["stats"]
    assert stats["expansions"] == 3
    assert stats["expansion_budget"] == 10
    assert stats["excluded_unknown"] == 1
    assert stats["incomplete_data"] is False


def test_json_infeasible_plan_block():
    plan = _plan(
        status=PlanStatus.Infeasible,
        assignment=None,
        reason="no dependency-compatible combination exists in the catalog",
    )
    rendered = json.loads(format.JsonFormat(True, True).format({}, [], plan))
    block = rendered["plan"]
    assert block["status"] == "infeasible"
    assert block["assignment"] is None
    assert block["changed_packages"] == 0
    assert "dependency-compatible" in block["reason"]


def test_json_inconclusive_plan_block_keeps_candidate_distinct():
    plan = _plan(
        status=PlanStatus.Inconclusive,
        assignment={"alpha": Version("1.1.0")},
        originals={"alpha": Version("1.0.0")},
        reason="expansion budget of 10 exhausted before the search completed",
    )
    rendered = json.loads(format.JsonFormat(True, True).format({}, [], plan))
    block = rendered["plan"]
    # The candidate is attached but the status must never claim optimality.
    assert block["status"] == "inconclusive"
    assert block["assignment"][0]["planned_version"] == "1.1.0"
    assert block["stats"]["incomplete_data"] is True


def test_other_formatters_accept_plan_argument():
    # Columns and Markdown keep their existing output shape; the plan
    # argument is accepted for interface uniformity and simply not rendered.
    vuln_data = _vuln_data()
    plan = _plan()
    columns = format.ColumnsFormat(False, False).format(vuln_data, [], plan)
    assert "Joint" not in columns
    markdown = format.MarkdownFormat(False, False).format(vuln_data, [], plan)
    assert "plan" not in markdown.lower()
