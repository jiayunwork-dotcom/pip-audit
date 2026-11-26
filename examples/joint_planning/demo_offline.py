#!/usr/bin/env python
"""
Fully offline joint-fix-planning demonstration.

Everything this script reads is local: a requirements-style manifest, a JSON
version catalog and a marker environment. No network access is performed, so
it runs unchanged with the interpreter in isolated mode::

    python -I demo_offline.py

The catalog shipped next to this script intentionally contains one
``"query_status": "unknown"`` version, so the first run is reported as
inconclusive. Pointing the script at ``catalog-complete.json`` (in which
every candidate version is fully queried) turns the same search into a proven
optimum.
"""

from __future__ import annotations

import json
from pathlib import Path

from packaging.version import Version

from pip_audit._plan import (
    LocalCatalogService,
    build_manifest,
    joint_fix_plan,
    load_catalog,
    plan_to_fix_versions,
)
from pip_audit._audit import AuditOptions, Auditor

HERE = Path(__file__).resolve().parent


def read_manifest(path: Path):
    """Parse a tiny ``name==version`` manifest without invoking pip."""
    manifest = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, version = line.split("==", 1)
        manifest.append((name.strip(), Version(version.strip())))
    return manifest


def main() -> None:
    marker_env = json.loads((HERE / "marker-env.json").read_text())
    manifest_pairs = read_manifest(HERE / "requirements.txt")

    for catalog_name in ("catalog.json", "catalog-complete.json"):
        print("=" * 72)
        print(f"catalog: {catalog_name}")
        catalog = load_catalog(HERE / catalog_name)

        # 1. The same local catalog also backs the offline audit step.
        service = LocalCatalogService(catalog)
        from pip_audit._service.interface import ResolvedDependency

        resolved = [ResolvedDependency(name, version) for name, version in manifest_pairs]
        print("-- offline audit (VulnerabilityService queries hit the catalog only) --")
        for dep, vulns in Auditor(service, AuditOptions()).audit(
            _ListSource(resolved)
        ):
            ids = ", ".join(v.id for v in vulns) or "no known vulnerabilities"
            print(f"  {dep.canonical_name} {dep.version}: {ids}")

        # 2. Joint planning over the same data.
        plan = joint_fix_plan(catalog, marker_env, build_manifest(resolved))
        print("-- joint plan --")
        print(f"  status        : {plan.status.value}")
        print(f"  reason        : {plan.reason}")
        print(f"  changed       : {plan.changed_packages} package(s)")
        for name, (old, new) in sorted(plan.changes.items()):
            print(f"    {name}: {old} -> {new}")
        print(
            "  expansions    : "
            f"{plan.stats.expansions} (budget {plan.stats.expansion_budget}), "
            f"constraint prunes {plan.stats.pruned_constraint}, "
            f"bound prunes {plan.stats.pruned_bound}"
        )
        print(
            "  data quality  : "
            f"excluded unknown={plan.stats.excluded_unknown}, "
            f"excluded vulnerable={plan.stats.excluded_vulnerable}, "
            f"incomplete={plan.stats.incomplete_data}"
        )

        # 3. The plan drives the same fix objects as the normal pipeline.
        fixes = plan_to_fix_versions(plan)
        print("-- fix objects --")
        for fix in fixes:
            print(f"  {fix.dep.canonical_name}: {fix.dep.version} => {fix.version}")
        if not fixes:
            print("  (none)")


class _ListSource:
    """Minimal DependencySource-like object feeding pre-resolved deps."""

    def __init__(self, deps):
        self._deps = deps

    def collect(self):
        return iter(self._deps)


if __name__ == "__main__":
    main()
