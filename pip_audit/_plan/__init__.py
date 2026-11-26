"""
Offline joint fix planning for `pip-audit`.

This package implements a fully local, network-free planning workflow:

* `pip_audit._plan.catalog` parses a local JSON version catalog describing
  package versions, their ``Requires-Dist`` metadata and vulnerability
  records, and exposes it both as a data structure and as a
  `~pip_audit._service.interface.VulnerabilityService` implementation.
* `pip_audit._plan.planner` searches the catalog for a jointly safe and
  dependency-compatible version combination, minimizing the number of
  packages whose version changes relative to the input manifest.
* `pip_audit._plan.joint` wires the planner into the existing
  audit/fix/reporting pipeline.
"""

from .catalog import (
    CatalogError,
    CatalogPackage,
    CatalogRequirement,
    CatalogVersion,
    CatalogVulnerability,
    LocalCatalogService,
    QueryStatus,
    VersionCatalog,
    load_catalog,
)
from .joint import (
    MarkerEnvironmentError,
    build_manifest,
    joint_fix_plan,
    parse_marker_env,
    plan_is_applicable,
    plan_to_fix_versions,
)
from .planner import (
    JointFixPlanner,
    PlanResult,
    PlanStats,
    PlanStatus,
)

__all__ = [
    "CatalogError",
    "CatalogPackage",
    "CatalogRequirement",
    "CatalogVulnerability",
    "CatalogVersion",
    "JointFixPlanner",
    "LocalCatalogService",
    "MarkerEnvironmentError",
    "PlanResult",
    "PlanStats",
    "PlanStatus",
    "QueryStatus",
    "VersionCatalog",
    "build_manifest",
    "joint_fix_plan",
    "load_catalog",
    "parse_marker_env",
    "plan_is_applicable",
    "plan_to_fix_versions",
]
