from __future__ import annotations

import pytest
from packaging.version import Version

from pip_audit._plan.catalog import VersionCatalog
from pip_audit._plan.planner import JointFixPlanner, PlanStatus
from pip_audit._service.interface import ResolvedDependency

PY311 = {"python_version": "3.11"}


def catalog(document: dict) -> VersionCatalog:
    base = {"schema_version": 1, "packages": {}}
    base["packages"] = document
    return VersionCatalog.from_dict(base)


def dep(name: str, version: str) -> ResolvedDependency:
    return ResolvedDependency(name=name, version=Version(version))


def queried(requires_dist=None, vulns=None):
    return {
        "query_status": "queried",
        "requires_dist": requires_dist or [],
        "vulnerabilities": vulns or [],
    }


def vuln(id_: str, *aliases: str) -> dict:
    return {"id": id_, "aliases": list(aliases), "description": ""}


# ---------------------------------------------------------------------------
# Status: optimal and change minimization
# ---------------------------------------------------------------------------


def test_optimal_when_manifest_already_safe():
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(), "2.0": queried()}},
            "b": {"versions": {"1.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert plan.assignment == {"a": Version("1.0"), "b": Version("1.0")}
    assert plan.changed_packages == 0
    assert plan.changes == {}


def test_changes_minimum_number_of_packages():
    # a 1.0 is vulnerable; a 2.0 requires b>=2. b 1.0 is clean, b 2.0 clean.
    # Keeping b at 1.0 forces a to stay vulnerable, so both must change: 2.
    # But add a 1.5 that is clean and still compatible with b 1.0 -> only a changes.
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V-A")]),
                    "1.5": queried(requires_dist=["b >=1.0"]),
                    "2.0": queried(requires_dist=["b >=2.0"]),
                }
            },
            "b": {
                "versions": {
                    "1.0": queried(),
                    "2.0": queried(),
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert plan.assignment == {"a": Version("1.5"), "b": Version("1.0")}
    assert plan.changed_packages == 1
    assert set(plan.changes) == {"a"}


def test_change_when_dependency_forces_it():
    # a 1.0 vulnerable, only fix a 2.0 which needs b>=2; b 1.0 clean but must move.
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V-A")]),
                    "2.0": queried(requires_dist=["b >=2.0"]),
                }
            },
            "b": {
                "versions": {
                    "1.0": queried(),
                    "2.0": queried(),
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert plan.changed_packages == 2
    assert plan.assignment == {"a": Version("2.0"), "b": Version("2.0")}


def test_result_is_deterministic_across_runs():
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(vulns=[vuln("V")]), "1.1": queried(), "1.2": queried()}},
            "b": {"versions": {"1.0": queried(), "2.0": queried()}},
        }
    )
    planner = JointFixPlanner(cat, PY311)
    first = planner.plan([dep("a", "1.0"), dep("b", "1.0")])
    second = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert first.assignment == second.assignment
    assert first.status == second.status


# ---------------------------------------------------------------------------
# Status: infeasible
# ---------------------------------------------------------------------------


def test_infeasible_when_no_safe_version_exists_complete_data():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V-A")]),
                    "1.1": queried(vulns=[vuln("V-A2")]),
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0")])
    assert plan.status is PlanStatus.Infeasible
    assert plan.assignment is None
    assert not plan.stats.incomplete_data
    assert plan.stats.excluded_vulnerable == 2


def test_infeasible_when_dependencies_cannot_be_met_internally():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(requires_dist=["external-pkg >=1.0"]),
                }
            },
            "b": {
                "versions": {"1.0": queried()},
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Infeasible
    assert "dependency-compatible" in plan.reason


def test_infeasible_when_specifier_ranges_disagree():
    # a needs b>=2, but the only safe b is 1.0.
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(requires_dist=["b >=2.0"])}},
            "b": {"versions": {"1.0": queried(), "2.0": queried(vulns=[vuln("V-B")])}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Infeasible


# ---------------------------------------------------------------------------
# Status: inconclusive due to missing data
# ---------------------------------------------------------------------------


def test_unknown_version_makes_nonzero_change_plan_inconclusive():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V-A")]),
                    "1.1": queried(),
                    "1.2": {"query_status": "unknown", "requires_dist": [], "vulnerabilities": []},
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0")])
    # A candidate exists, but the unqueried 1.2 might be equally good/better.
    assert plan.status is PlanStatus.Inconclusive
    assert plan.assignment == {"a": Version("1.1")}
    assert plan.stats.incomplete_data
    assert plan.stats.excluded_unknown == 1


def test_zero_change_plan_is_optimal_even_with_unknown_data_elsewhere():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(),
                    "2.0": {"query_status": "unknown", "requires_dist": [], "vulnerabilities": []},
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert plan.changed_packages == 0


def test_only_unknown_candidates_is_inconclusive_not_infeasible():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V-A")]),
                    "2.0": {"query_status": "unknown", "requires_dist": [], "vulnerabilities": []},
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0")])
    assert plan.status is PlanStatus.Inconclusive
    assert plan.assignment is None


def test_manifest_package_absent_from_catalog_is_inconclusive():
    cat = catalog({"a": {"versions": {"1.0": queried()}}})
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("missing", "1.0")])
    assert plan.status is PlanStatus.Inconclusive
    assert plan.assignment is None
    assert plan.stats.missing_manifest_versions == 1
    assert "absent from the version catalog" in plan.reason


def test_manifest_version_absent_but_other_versions_exist():
    # The package is present, just not the pinned version; planning proceeds
    # from the available safe candidates (original kept for change accounting).
    cat = catalog({"a": {"versions": {"2.0": queried(), "3.0": queried()}}})
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert plan.originals == {"a": Version("1.0")}
    assert plan.assignment == {"a": Version("2.0")}
    assert plan.changed_packages == 1


# ---------------------------------------------------------------------------
# Marker activation and extras
# ---------------------------------------------------------------------------


def test_inactive_marker_requirement_is_ignored():
    # The only requirement on the external package is inactive on py3.11.
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(
                        requires_dist=[
                            "external >=1.0; python_version < '3.0'",
                            "b >=1.0; python_version >= '3.8'",
                        ]
                    ),
                }
            },
            "b": {"versions": {"1.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Optimal


def test_active_marker_requirement_must_be_satisfied():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(requires_dist=["b >=2.0; python_version >= '3.8'"]),
                }
            },
            "b": {"versions": {"1.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Infeasible
    # Under an old interpreter the marker would be inactive and the same
    # combination would be feasible.
    plan_old = JointFixPlanner(cat, {"python_version": "2.7"}).plan(
        [dep("a", "1.0"), dep("b", "1.0")]
    )
    assert plan_old.status is PlanStatus.Optimal


def test_extras_are_never_activated_even_if_caller_sets_extra():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(requires_dist=["b >=2.0; extra == 'feature'"]),
                }
            },
            "b": {"versions": {"1.0": queried()}},
        }
    )
    # The extra-guarded requirement would fail (b>=2 unavailable); extras
    # being forced off means the requirement is inactive and planning succeeds.
    plan = JointFixPlanner(cat, {"python_version": "3.11", "extra": "feature"}).plan(
        [dep("a", "1.0"), dep("b", "1.0")]
    )
    assert plan.status is PlanStatus.Optimal


def test_requirement_without_marker_is_always_active():
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(requires_dist=["b >=2.0"])}},
            "b": {"versions": {"1.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, {}).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Infeasible


# ---------------------------------------------------------------------------
# Vulnerability ignoring
# ---------------------------------------------------------------------------


def test_ignored_vulnerability_by_alias_allows_keeping_version():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("VULN-A", "CVE-A", "GHSA-x")]),
                    "2.0": queried(),
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311, ignored_vulns={"CVE-A"}).plan([dep("a", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert plan.assignment == {"a": Version("1.0")}
    assert plan.changed_packages == 0


def test_unignored_second_vulnerability_still_blocks():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V1", "CVE-1"), vuln("V2", "CVE-2")]),
                    "2.0": queried(),
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311, ignored_vulns={"CVE-1"}).plan([dep("a", "1.0")])
    assert plan.assignment == {"a": Version("2.0")}


# ---------------------------------------------------------------------------
# Expansion budget
# ---------------------------------------------------------------------------


def test_expansions_never_exceed_budget():
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(vulns=[vuln("V")]), "1.1": queried(), "1.2": queried()}},
            "b": {"versions": {"1.0": queried(), "2.0": queried(), "3.0": queried()}},
            "c": {"versions": {"1.0": queried(), "2.0": queried(), "3.0": queried()}},
        }
    )
    for budget in (0, 1, 2, 5):
        plan = JointFixPlanner(cat, PY311, expansion_budget=budget).plan(
            [dep("a", "1.0"), dep("b", "1.0"), dep("c", "1.0")]
        )
        assert plan.stats.expansions <= budget
        assert plan.stats.expansion_budget == budget


def test_budget_exhaustion_is_inconclusive():
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(vulns=[vuln("V")]), "1.1": queried(), "1.2": queried()}},
            "b": {"versions": {"1.0": queried(), "2.0": queried(), "3.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311, expansion_budget=0).plan(
        [dep("a", "1.0"), dep("b", "1.0")]
    )
    assert plan.status is PlanStatus.Inconclusive
    assert plan.stats.budget_exhausted
    assert plan.assignment is None
    assert "budget" in plan.reason


def test_budget_cutoff_with_incumbent_is_inconclusive_not_optimal():
    # A feasible combination exists and is found within the budget, but the
    # cutoff means optimality was never proven. The assignment must be
    # reported as an inconclusive candidate, not an optimum.
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V")]),
                    "1.1": queried(),
                    "1.2": queried(),
                    "1.3": queried(),
                }
            },
            "b": {
                "versions": {"1.0": queried(), "2.0": queried(), "3.0": queried()}
            },
        }
    )
    plan = JointFixPlanner(cat, PY311, expansion_budget=2).plan(
        [dep("a", "1.0"), dep("b", "1.0")]
    )
    assert plan.stats.budget_exhausted
    assert plan.status is PlanStatus.Inconclusive
    assert plan.assignment is not None
    assert "candidate" in (plan.reason or "")


def test_zero_change_incumbent_stays_optimal_even_when_budget_runs_out():
    # If the incumbent changes nothing, no unexplored branch can beat it.
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(), "2.0": queried()}},
            "b": {"versions": {"1.0": queried(), "2.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311, expansion_budget=0).plan(
        [dep("a", "1.0"), dep("b", "1.0")]
    )
    assert plan.status is PlanStatus.Optimal
    assert plan.changed_packages == 0


def test_unlimited_budget_completes_exhaustively():
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(vulns=[vuln("V")]), "1.1": queried()}},
            "b": {"versions": {"1.0": queried(), "2.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert plan.stats.expansion_budget is None
    assert not plan.stats.budget_exhausted


def test_negative_budget_rejected():
    cat = catalog({"a": {"versions": {"1.0": queried()}}})
    with pytest.raises(ValueError, match="non-negative"):
        JointFixPlanner(cat, PY311, expansion_budget=-1)


# ---------------------------------------------------------------------------
# Backtracking / propagation correctness
# ---------------------------------------------------------------------------


def test_backtracking_restores_domains_and_finds_solution():
    # a has two safe versions: 1.1 (needs b==2.0) and 1.2 (needs b==1.0).
    # b's safe domain is {1.0, 2.0}. The first branch (1.1 with original-first
    # ordering only if original differs) must backtrack when constraints of
    # later packages conflict, and domains must be restored correctly.
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V-A")]),
                    "1.1": queried(requires_dist=["b ==2.0"]),
                    "1.2": queried(requires_dist=["b ==1.0"]),
                }
            },
            "b": {"versions": {"1.0": queried(), "2.0": queried()}},
            # c forces b to 1.0, making a's 1.1 branch impossible.
            "c": {"versions": {"1.0": queried(requires_dist=["b ==1.0"])}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan(
        [dep("a", "1.0"), dep("b", "1.0"), dep("c", "1.0")]
    )
    assert plan.status is PlanStatus.Optimal
    assert plan.assignment == {
        "a": Version("1.2"),
        "b": Version("1.0"),
        "c": Version("1.0"),
    }
    # Only `a` needed to change; b and c keep their originals.
    assert plan.changed_packages == 1


def test_forward_checking_prunes_dead_assignments_early():
    # Whichever version of a is picked, it requires b>=3 which does not exist.
    # Propagation must empty b's domain at the root rather than explore leaves.
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(requires_dist=["b >=3.0"]),
                    "2.0": queried(requires_dist=["b >=3.0"]),
                }
            },
            "b": {"versions": {"1.0": queried(), "2.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("b", "1.0")])
    assert plan.status is PlanStatus.Infeasible
    # Root-level arc consistency rejects everything before any expansion.
    assert plan.stats.expansions == 0
    assert plan.stats.pruned_constraint >= 1


def test_duplicate_manifest_entries_collapse():
    cat = catalog({"a": {"versions": {"1.0": queried(), "2.0": queried()}}})
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0"), dep("A", "1.0")])
    assert plan.status is PlanStatus.Optimal
    assert list(plan.assignment) == ["a"]


def test_prerelease_versions_are_valid_candidates():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V")]),
                    "2.0a1": queried(),
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0")])
    assert plan.assignment == {"a": Version("2.0a1")}


def test_transitive_requirement_chain_is_checked():
    # a -> b>=2 -> c>=2; all must line up inside the manifest.
    cat = catalog(
        {
            "a": {"versions": {"1.0": queried(requires_dist=["b >=2.0"])}},
            "b": {
                "versions": {
                    "1.0": queried(),
                    "2.0": queried(requires_dist=["c >=2.0"]),
                }
            },
            "c": {"versions": {"1.0": queried(), "2.0": queried()}},
        }
    )
    plan = JointFixPlanner(cat, PY311).plan(
        [dep("a", "1.0"), dep("b", "1.0"), dep("c", "1.0")]
    )
    assert plan.status is PlanStatus.Optimal
    assert plan.assignment == {
        "a": Version("1.0"),
        "b": Version("2.0"),
        "c": Version("2.0"),
    }
    assert plan.changed_packages == 2


def test_stats_are_populated():
    cat = catalog(
        {
            "a": {
                "versions": {
                    "1.0": queried(vulns=[vuln("V")]),
                    "2.0": queried(),
                }
            },
        }
    )
    plan = JointFixPlanner(cat, PY311).plan([dep("a", "1.0")])
    stats = plan.stats
    assert stats.safe_candidates == 1
    assert stats.excluded_vulnerable == 1
    assert stats.excluded_unknown == 0
    assert stats.missing_manifest_versions == 0
    assert stats.expansions >= 1


def test_larger_catalog_completes_within_reasonable_budget():
    # Six packages with several candidates each; assert tractability and that
    # the bound keeps expansion counts well under the raw combinatorial size.
    packages = {}
    for letter in "abcdef":
        packages[letter] = {
            "versions": {
                f"{n}.0": queried(requires_dist=[]) for n in range(1, 5)
            }
        }
    # Introduce one vulnerable pinned original to force some work.
    packages["a"]["versions"]["1.0"] = queried(vulns=[vuln("V-A")])
    cat = catalog(packages)
    manifest = [dep(letter, "1.0") for letter in "abcdef"]
    plan = JointFixPlanner(cat, PY311, expansion_budget=10_000).plan(manifest)
    assert plan.status is PlanStatus.Optimal
    assert plan.changed_packages == 1
    assert plan.stats.expansions <= 10_000
    # 4^6 == 4096 raw combinations; pruning should keep us well under that.
    assert plan.stats.expansions < 4096
