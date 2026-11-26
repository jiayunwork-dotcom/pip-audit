# Offline joint fix planning

`pip-audit`'s normal fix advice is computed **per package**: each vulnerable
dependency is upgraded independently to the first release without known
vulnerabilities. Because the individual suggestions ignore the
`Requires-Dist` relationships between packages, they can describe a set of
versions that cannot be installed together.

The joint planner solves the corresponding *combinatorial* problem on local
data:

> Given a pinned manifest and a finite catalog of candidate versions with
> their dependency metadata and vulnerability records, find a
> dependency-compatible combination in which every picked version is fully
> queried and free of unignored vulnerabilities, changing as few manifest
> packages as possible.

Everything the planner reads is local; no network service is contacted.

## 1. The local JSON version catalog

A catalog is one JSON document. Package names may use any PEP 503 spelling
and are canonicalized internally; version strings follow PEP 440 and
`requires_dist` entries follow PEP 508.

```json
{
  "schema_version": 1,
  "generated_at": "2026-11-26T00:00:00Z",
  "packages": {
    "alpha": {
      "versions": {
        "1.0.0": {
          "query_status": "queried",
          "requires_dist": [
            "beta >=2.0; python_version >= '3.8'",
            "beta[feature] >=2.0; extra == 'feature'"
          ],
          "vulnerabilities": [
            {
              "id": "PYSEC-2024-0001",
              "aliases": ["CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"],
              "description": "optional human-readable text"
            }
          ]
        },
        "1.1.0": {
          "query_status": "queried",
          "requires_dist": ["beta >=2.1"],
          "vulnerabilities": []
        },
        "1.2.0": {
          "query_status": "unknown",
          "requires_dist": ["beta >=2.1"],
          "vulnerabilities": []
        }
      }
    }
  }
}
```

### Distinguishing "queried and clean" from "no data"

The per-version `query_status` field is the key distinction:

| value       | meaning                                                                 | usable in a safe combination? |
|-------------|-------------------------------------------------------------------------|-------------------------------|
| `"queried"` | the vulnerability lookup was performed; `vulnerabilities` is authoritative. An empty list means **queried and found no vulnerabilities**. | yes, if the list contains no unignored entry |
| `"unknown"` | no lookup data exists for this release. It cannot be certified safe.    | never                         |

An `"unknown"` version is therefore not the same thing as a clean version:
it is excluded from every safe combination, and its presence prevents the
planner from claiming a definitive optimum or infeasibility when it could
still affect the answer. Malformed catalogs are rejected at load time — for
example, an `"unknown"` entry carrying vulnerability records, duplicate
versions, or names that collide after canonicalization.

## 2. What makes a combination valid

A combination assigns exactly one catalog version to **each** package in the
manifest and must satisfy all of the following:

1. **Dependency compatibility.** Every *active* `Requires-Dist` of every
   picked version must be satisfied by the picked version of another
   manifest package. Activation is decided by evaluating the requirement's
   PEP 508 marker against the **explicitly supplied** marker environment; no
   platform values are inferred. Extras are never activated (an empty
   `extra` is forced), so markers such as `extra == "feature"` always
   evaluate false, and `requires_dist` entries that only mention extras do
   not constrain the search. A requirement pointing at a package outside the
   manifest is unsatisfiable by construction.
2. **Safety.** Every picked version has `query_status: "queried"` and has no
   vulnerability left after applying the ignore set. Ignoring reuses the
   existing ID/alias rule (`VulnerabilityResult.has_any_id`): an ignored ID
   matches when it equals the vulnerability's own ID or any of its aliases.
3. **Change minimality.** Among all valid combinations, the planner returns
   one minimizing the number of packages whose version differs from the
   manifest; ties are broken deterministically.

## 3. Search, pruning, and the optimality argument

The search is depth-first **branch and bound** over package/version
assignments (`pip_audit/_plan/planner.py`):

* the safety rules are applied as a pre-filter, so unqueried or vulnerable
  releases never enter a package's candidate domain;
* after every assignment the planner reduces domains to an **arc
  consistency fixpoint**: a candidate survives only if each of its active
  requirements can still be met by some surviving candidate (or the fixed
  assignment) of the target package. Domain reductions are snapshotted and
  undone on backtracking; an emptied domain prunes the branch immediately;
* the change count is monotone along any path, so the best solution found so
  far acts as an upper bound and branches that cannot beat it are pruned;
* each package's own manifest version is tried first and the most
  constrained package is expanded first, so a zero-change incumbent is
  found as early as possible.

With an unlimited budget the search is exhaustive: every feasible leaf is
reachable, so a returned combination is **proven optimal**, and an empty
result over complete data is **proven infeasible**.

The worst case remains exponential — `O(∏ candidate counts)` expansions,
each dominated by an `O(n²·d²·r)` arc-consistency step — but propagation and
the change bound eliminate most of the theoretical tree, and the caller can
cap the work.

## 4. The expansion budget and public statistics

`--plan-expansion-budget N` (or `expansion_budget=` in the library) caps the
number of *version-binding expansions*. The counter is incremented before a
node is expanded and checked against the limit first, so the actual count
exposed in the result can never exceed the configured value:

```
expansions, expansion_budget, pruned_constraint, pruned_bound,
safe_candidates, excluded_unknown, excluded_vulnerable,
missing_manifest_versions, budget_exhausted, incomplete_data
```

## 5. The three result states

| status          | meaning                                                                 |
|-----------------|-------------------------------------------------------------------------|
| `optimal`       | a safe compatible combination was found and proven change-minimal (a zero-change result stays optimal even if unrelated `"unknown"` releases exist, since no data can improve on zero changes). |
| `infeasible`    | exhaustive search over fully queried data found no safe compatible combination. |
| `inconclusive`  | the expansion budget was exhausted, or missing query data (`"unknown"` releases or absent manifest packages) could still change the answer. Any attached assignment is a *candidate*, never a certified optimum, and is not auto-applied by `--fix`. |

## 6. Integration with the existing pipeline

* `LocalCatalogService` is a `VulnerabilityService` backed by the same
  catalog, so the existing `Auditor` produces audit results fully offline;
  releases missing from the catalog come back as `SkippedDependency`, just
  as they do for a 404 from the network services.
* When planning is enabled, one `PlanResult` constrains both the library
  fix suggestions (`plan_to_fix_versions`) and the CLI's `--fix`
  application; the legacy per-package `resolve_fix_versions` path is not run.
  When planning is not enabled, nothing changes in the original flow.
* The JSON report gains a `plan` block carrying the status, the assignment
  (with per-package `changed` flags), the change count and the statistics
  above. Columns/Markdown/CycloneDX keep their existing shape; the CLI
  additionally prints a planning summary on stderr.

### CLI

```bash
pip-audit -r requirements.txt --no-deps --disable-pip \
  --plan-catalog catalog.json \
  --plan-marker-env python_version=3.11 \
  --plan-marker-env-file marker-env.json \
  --plan-expansion-budget 1000 \
  --fix --format json -o report.json
```

`--plan-catalog` implies a fully local run (it replaces the online
vulnerability service). `--plan-marker-env` may be repeated; entries take
precedence over the JSON file.

### Library

```python
from packaging.version import Version
from pip_audit._plan import (
    load_catalog, joint_fix_plan, plan_to_fix_versions, plan_is_applicable,
)
from pip_audit._service.interface import ResolvedDependency

catalog = load_catalog("catalog.json")
manifest = [ResolvedDependency("alpha", Version("1.0.0"))]
plan = joint_fix_plan(
    catalog,
    {"python_version": "3.11"},
    manifest,
    ignored_vulns={"CVE-2024-0001"},
    expansion_budget=1000,
)
if plan_is_applicable(plan):
    fixes = plan_to_fix_versions(plan)
```
