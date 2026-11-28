"""
Glue between the joint fix planner and pip-audit's existing audit/fix flow.

When joint planning is *not* enabled, the CLI and library keep their original
per-package behavior (`pip_audit._fix.resolve_fix_versions`). When it is
enabled, the same `PlanResult` constrains both the fix suggestions emitted
through the library API and the CLI's reporting/application of fixes:

* `joint_fix_plan` builds the manifest from collected dependencies and runs
  a `~pip_audit._plan.planner.JointFixPlanner`;
* `plan_to_fix_versions` translates a proven plan into the existing
  `~pip_audit._fix.ResolvedFixVersion` objects, so the requirement-source
  fix machinery (rewriting requirements files, etc.) works unchanged.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import cast

from packaging.utils import canonicalize_name
from packaging.version import Version

from pip_audit._fix import ResolvedFixVersion
from pip_audit._plan.catalog import VersionCatalog, load_catalog
from pip_audit._plan.planner import JointFixPlanner, PlanResult, PlanStatus
from pip_audit._policy import PolicyError, VulnerabilityPolicy, load_policy
from pip_audit._service.interface import Dependency, ResolvedDependency

logger = logging.getLogger(__name__)


class MarkerEnvironmentError(Exception):
    """
    Raised when a caller-supplied marker environment is malformed.
    """

    pass


def parse_marker_env(
    assignments: Iterable[str] | None = None,
    env_file: str | Path | None = None,
) -> dict[str, str]:
    """
    Build the explicit marker environment from CLI-style inputs.

    `assignments` is an iterable of ``KEY=VALUE`` strings; `env_file` is an
    optional JSON file containing a single flat string-to-string object.
    Later assignments override earlier ones and values from the file.

    No platform autodetection is performed: only explicitly supplied keys
    exist, which keeps planning fully reproducible and offline.
    """
    env: dict[str, str] = {}
    if env_file is not None:
        path = Path(env_file)
        try:
            with path.open("r", encoding="utf-8") as io:
                raw = json.load(io)
        except OSError as e:
            raise MarkerEnvironmentError(
                f"could not read marker environment file {path}: {e}"
            ) from e
        except json.JSONDecodeError as e:
            raise MarkerEnvironmentError(
                f"marker environment file {path} is not valid JSON: {e}"
            ) from e
        if not isinstance(raw, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in raw.items()
        ):
            raise MarkerEnvironmentError(
                f"marker environment file {path} must contain a flat object of string values"
            )
        env.update(raw)

    for item in assignments or ():
        if "=" not in item:
            raise MarkerEnvironmentError(
                f"marker environment assignment {item!r} must have the form KEY=VALUE"
            )
        key, value = item.split("=", 1)
        if not key:
            raise MarkerEnvironmentError(f"marker environment assignment {item!r} has an empty key")
        env[key] = value
    return env


def build_manifest(dependencies: Iterable[Dependency]) -> list[ResolvedDependency]:
    """
    Extract the pinned manifest from collected/audited dependencies.

    Skipped dependencies (for example releases absent from the local
    catalog) are excluded; the planner reports them separately as missing
    catalog data. Duplicate entries for the same package collapse to the
    first occurrence.
    """
    manifest: list[ResolvedDependency] = []
    seen: set[str] = set()
    for dep in dependencies:
        if dep.is_skipped():
            continue
        name = canonicalize_name(dep.name)
        if name in seen:
            continue
        seen.add(name)
        resolved = cast(ResolvedDependency, dep)
        manifest.append(ResolvedDependency(name=resolved.name, version=resolved.version))
    return manifest


def joint_fix_plan(
    catalog: VersionCatalog | str | Path,
    marker_env: dict[str, str],
    manifest: Iterable[ResolvedDependency],
    *,
    ignored_vulns: set[str] | None = None,
    policy: VulnerabilityPolicy | str | Path | None = None,
    audit_time: str | datetime | None = None,
    expansion_budget: int | None = None,
) -> PlanResult:
    """
    Run joint fix planning against a local catalog for the given manifest.

    `catalog` may be an already-parsed `VersionCatalog` or a path to a JSON
    catalog file. Everything this function touches is local; no network
    access occurs.

    `policy` may be a loaded `VulnerabilityPolicy` or a path to a policy JSON
    file. A path requires `audit_time`; both are validated before any search
    begins, so a malformed policy raises `PolicyError` rather than silently
    planning without one.
    """
    if not isinstance(catalog, VersionCatalog):
        catalog = load_catalog(catalog)
    if isinstance(policy, (str, Path)):
        if audit_time is None:
            raise PolicyError("audit_time is required when a policy file is supplied")
        policy = load_policy(policy, audit_time)
    elif policy is not None and audit_time is not None:
        # A pre-loaded policy already carries its bound instant; comparing the
        # two would be ambiguous, so reject the combination outright.
        raise PolicyError("audit_time is only valid together with a policy file path")
    planner = JointFixPlanner(
        catalog,
        marker_env,
        ignored_vulns=ignored_vulns,
        policy=policy,
        expansion_budget=expansion_budget,
    )
    return planner.plan(list(manifest))


def plan_to_fix_versions(
    plan: PlanResult,
    manifest: Iterable[ResolvedDependency] | None = None,
) -> list[ResolvedFixVersion]:
    """
    Translate a plan's assignment into pip-audit fix objects.

    Only packages whose planned version differs from the manifest version
    produce a `ResolvedFixVersion`. Returns an empty list when the plan has
    no assignment (infeasible or an inconclusive search with no candidate).

    When `manifest` is supplied, the original `ResolvedDependency` objects
    (including their uncanonicalized name spelling) are reused as the fix's
    `dep`. This matters for callers such as the CLI, which key audit results
    by those exact objects. Without a manifest, canonicalized dependencies
    are constructed instead.

    Callers decide whether the resulting suggestions may be applied based on
    `PlanResult.status`: an `~pip_audit._plan.planner.PlanStatus.Inconclusive`
    assignment is a best-effort candidate, not a certified optimum.
    """
    if plan.assignment is None:
        return []
    original_deps: dict[str, ResolvedDependency] = {}
    if manifest is not None:
        for dep in manifest:
            original_deps.setdefault(canonicalize_name(dep.name), dep)

    fixes: list[ResolvedFixVersion] = []
    for name, new_version in plan.assignment.items():
        old_version = plan.originals[name]
        if old_version == new_version:
            continue
        dep = original_deps.get(name) or ResolvedDependency(name=name, version=old_version)
        fixes.append(
            ResolvedFixVersion(
                dep=dep,
                version=Version(str(new_version)),
            )
        )
    return fixes


def plan_is_applicable(plan: PlanResult) -> bool:
    """
    Whether a plan's suggestions may be applied to the dependency source.

    Only proven-optimal plans are applied automatically; inconclusive
    candidates are reported but never written out as "the" fix.
    """
    return plan.status is PlanStatus.Optimal and plan.assignment is not None
