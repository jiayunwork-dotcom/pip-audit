"""
Local JSON version catalogs for offline joint fix planning.

A catalog is a single JSON document with the following structure::

    {
      "schema_version": 1,
      "generated_at": "2026-11-26T00:00:00Z",   # optional, informational
      "packages": {
        "package-name": {
          "versions": {
            "1.2.3": {
              "query_status": "queried",        # or "unknown"
              "requires_dist": [
                "other-pkg >= 1.0; python_version >= '3.10'",
                "optional-pkg; extra == 'foo'"
              ],
              "vulnerabilities": [
                {
                  "id": "PYSEC-2024-0001",
                  "aliases": ["CVE-2024-0001", "GHSA-aaaa-bbbb-cccc"],
                  "description": "..."          # optional
                }
              ]
            }
          }
        }
      }
    }

The ``query_status`` field is what distinguishes the two states a catalog
entry can be in:

* ``"queried"`` means the version's vulnerability data was looked up and the
  ``vulnerabilities`` list is authoritative: an empty list means *queried and
  found no vulnerabilities*.
* ``"unknown"`` means no vulnerability lookup data is available for this
  version. Such a version can never be part of a safe combination, and its
  presence can prevent the planner from proving optimality or infeasibility.

Package names may be written in any PEP 503-compatible form (``foo.bar``,
``Foo-Bar`` ...); they are canonicalized internally. Version strings are
parsed with `packaging.version.Version` and ``requires_dist`` entries with
`packaging.requirements.Requirement`, i.e. they use standard PEP 440/508
syntax. Markers are evaluated later, against an explicitly supplied
environment (see `pip_audit._plan.planner`).
"""

from __future__ import annotations

import enum
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

from packaging.markers import Marker
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pip_audit._service.interface import (
    Dependency,
    ResolvedDependency,
    SkippedDependency,
    VulnerabilityRecord,
    VulnerabilityResult,
    VulnerabilityService,
)

logger = logging.getLogger(__name__)

CATALOG_SCHEMA_VERSION = 1


class CatalogError(Exception):
    """
    Raised when a local version catalog is missing, unreadable or malformed.
    """

    pass


class QueryStatus(enum.Enum):
    """
    The vulnerability-query state of a catalog version.
    """

    Queried = "queried"
    """The version was queried; its vulnerability list is authoritative."""

    Unknown = "unknown"
    """No query data is available; the version cannot be certified safe."""

    @classmethod
    def from_str(cls, raw: str) -> QueryStatus:
        """Parse a catalog ``query_status`` string into an enum member."""
        try:
            return cls(raw)
        except ValueError as e:
            raise CatalogError(
                f"invalid query_status {raw!r}: expected one of {', '.join(s.value for s in cls)}"
            ) from e


@dataclass(frozen=True)
class CatalogRequirement:
    """
    A single parsed ``Requires-Dist`` entry of a catalog version.

    `raw` is the original PEP 508 requirement string, `name` the
    PEP 503-canonicalized dependency name, `specifier` the PEP 440 version
    constraint and `marker` the parsed environment marker (or `None`).
    """

    raw: str
    name: str
    specifier: SpecifierSet = field(default_factory=SpecifierSet)
    marker: Marker | None = None

    @classmethod
    def parse(cls, raw: str) -> CatalogRequirement:
        """Parse a PEP 508 requirement string into a `CatalogRequirement`."""
        try:
            req = Requirement(raw)
        except InvalidRequirement as e:
            raise CatalogError(f"invalid requires_dist entry {raw!r}: {e}") from e
        return cls(
            raw=raw,
            name=canonicalize_name(req.name),
            specifier=req.specifier,
            marker=req.marker,
        )


@dataclass(frozen=True)
class CatalogVulnerability:
    """
    A vulnerability record attached to a catalog version.
    """

    id: str
    aliases: frozenset[str] = frozenset()
    description: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CatalogVulnerability:
        """Build a `CatalogVulnerability` from a validated JSON object."""
        if not isinstance(raw, dict):
            raise CatalogError(f"vulnerability entry must be an object, got {type(raw).__name__}")
        id_ = raw.get("id")
        if not isinstance(id_, str) or not id_:
            raise CatalogError(f"vulnerability entry is missing a string 'id': {raw!r}")
        aliases = raw.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            raise CatalogError(f"vulnerability {id_!r}: 'aliases' must be a list of strings")
        description = raw.get("description", "")
        if not isinstance(description, str):
            raise CatalogError(f"vulnerability {id_!r}: 'description' must be a string")
        return cls(id=id_, aliases=frozenset(aliases), description=description)


@dataclass(frozen=True)
class CatalogVersion:
    """
    A single version of a package inside a `VersionCatalog`.
    """

    version: Version
    query_status: QueryStatus
    requires_dist: tuple[CatalogRequirement, ...]
    vulnerabilities: tuple[CatalogVulnerability, ...]

    @property
    def is_queried(self) -> bool:
        """
        Whether full vulnerability query data is available for this version.
        """
        return self.query_status is QueryStatus.Queried

    def has_unignored_vulnerability(self, ignored_ids: set[str]) -> bool:
        """
        Whether this version carries a vulnerability not covered by
        `ignored_ids`. Ignoring follows the same ID/alias rule as the rest of
        pip-audit: an ignore matches when the ignored ID equals the
        vulnerability's ID or any of its aliases.
        """
        for vuln in self.vulnerabilities:
            if ignored_ids.isdisjoint({vuln.id, *vuln.aliases}):
                return True
        return False

    @classmethod
    def from_dict(cls, raw_version: str, raw: dict[str, Any]) -> CatalogVersion:
        """Parse one version entry of a catalog package."""
        if not isinstance(raw, dict):
            raise CatalogError(
                f"version {raw_version!r}: entry must be an object, got {type(raw).__name__}"
            )
        try:
            version = Version(raw_version)
        except InvalidVersion as e:
            raise CatalogError(f"invalid version {raw_version!r}: {e}") from e

        status = QueryStatus.from_str(raw.get("query_status", ""))

        raw_requires = raw.get("requires_dist", [])
        if not isinstance(raw_requires, list) or not all(isinstance(r, str) for r in raw_requires):
            raise CatalogError(
                f"version {raw_version!r}: 'requires_dist' must be a list of requirement strings"
            )
        requires_dist = tuple(CatalogRequirement.parse(r) for r in raw_requires)

        raw_vulns = raw.get("vulnerabilities", [])
        if not isinstance(raw_vulns, list):
            raise CatalogError(f"version {raw_version!r}: 'vulnerabilities' must be a list")
        vulnerabilities = tuple(CatalogVulnerability.from_dict(v) for v in raw_vulns)
        if status is QueryStatus.Unknown and vulnerabilities:
            raise CatalogError(
                f"version {raw_version!r}: query_status 'unknown' versions must not carry "
                "vulnerability records"
            )
        return cls(
            version=version,
            query_status=status,
            requires_dist=requires_dist,
            vulnerabilities=vulnerabilities,
        )


@dataclass(frozen=True)
class CatalogPackage:
    """
    A package and all of its versions recorded in a `VersionCatalog`.
    """

    name: str
    versions: tuple[CatalogVersion, ...]

    def get(self, version: Version) -> CatalogVersion | None:
        """Return the catalog entry for `version`, or `None` if absent."""
        for entry in self.versions:
            if entry.version == version:
                return entry
        return None


@dataclass(frozen=True)
class VersionCatalog:
    """
    A parsed local JSON version catalog.

    Packages and versions are keyed by canonicalized package name and parsed
    `~packaging.version.Version` respectively.
    """

    packages: dict[str, CatalogPackage]
    schema_version: int = CATALOG_SCHEMA_VERSION
    generated_at: str | None = None

    def get_package(self, name: str) -> CatalogPackage | None:
        """Return the catalog package for `name`, or `None` if absent."""
        return self.packages.get(canonicalize_name(name))

    def get_version(self, name: str, version: Version) -> CatalogVersion | None:
        """Return the `name`/`version` entry, or `None` if either is absent."""
        package = self.get_package(name)
        if package is None:
            return None
        return package.get(version)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> VersionCatalog:
        """Parse and validate a full catalog JSON document."""
        if not isinstance(raw, dict):
            raise CatalogError(f"catalog document must be a JSON object, got {type(raw).__name__}")
        schema_version = raw.get("schema_version", CATALOG_SCHEMA_VERSION)
        if schema_version != CATALOG_SCHEMA_VERSION:
            raise CatalogError(
                f"unsupported catalog schema_version {schema_version!r}; "
                f"this pip-audit supports {CATALOG_SCHEMA_VERSION}"
            )
        generated_at = raw.get("generated_at")
        if generated_at is not None and not isinstance(generated_at, str):
            raise CatalogError("'generated_at' must be a string when present")

        raw_packages = raw.get("packages")
        if not isinstance(raw_packages, dict):
            raise CatalogError("catalog document must contain a 'packages' object")

        packages: dict[str, CatalogPackage] = {}
        for raw_name, raw_package in raw_packages.items():
            if not isinstance(raw_package, dict):
                raise CatalogError(f"package {raw_name!r}: entry must be an object")
            raw_versions = raw_package.get("versions")
            if not isinstance(raw_versions, dict) or not raw_versions:
                raise CatalogError(
                    f"package {raw_name!r}: must contain a non-empty 'versions' object"
                )
            canonical = canonicalize_name(raw_name)
            if canonical in packages:
                raise CatalogError(
                    f"package names {raw_name!r} collide after canonicalization "
                    f"with an earlier entry ({canonical!r})"
                )
            versions = tuple(
                CatalogVersion.from_dict(raw_version, raw_entry)
                for raw_version, raw_entry in raw_versions.items()
            )
            seen_versions: set[Version] = set()
            for entry in versions:
                if entry.version in seen_versions:
                    raise CatalogError(f"package {canonical!r}: duplicate version {entry.version}")
                seen_versions.add(entry.version)
            packages[canonical] = CatalogPackage(name=canonical, versions=versions)

        return cls(packages=packages, schema_version=schema_version, generated_at=generated_at)


def load_catalog(path: str | Path) -> VersionCatalog:
    """
    Load and validate a `VersionCatalog` from a local JSON file.

    Raises `CatalogError` if the file cannot be read or does not conform to
    the catalog schema. No network access is performed.
    """
    path = Path(path)
    try:
        with path.open("r", encoding="utf-8") as io:
            raw = json.load(io)
    except OSError as e:
        raise CatalogError(f"could not read version catalog {path}: {e}") from e
    except json.JSONDecodeError as e:
        raise CatalogError(f"version catalog {path} is not valid JSON: {e}") from e
    return VersionCatalog.from_dict(raw)


class LocalCatalogService(VulnerabilityService):
    """
    A `VulnerabilityService` backed entirely by a local `VersionCatalog`.

    This lets the ordinary `~pip_audit._audit.Auditor` pipeline run fully
    offline: every `query` is answered from the catalog. A package or
    version absent from the catalog is returned as a
    `~pip_audit._service.interface.SkippedDependency`, mirroring the behavior
    of the networked services when a release cannot be found. Versions
    recorded with ``query_status: "unknown"`` return no results here; the
    planner treats them separately as uncertified.
    """

    def __init__(self, catalog: VersionCatalog) -> None:
        """Create a service that answers every query from `catalog`."""
        self._catalog = catalog

    @property
    def catalog(self) -> VersionCatalog:
        """The catalog backing this service."""
        return self._catalog

    def query(self, spec: Dependency) -> tuple[Dependency, list[VulnerabilityResult]]:
        """
        Query vulnerability data for `spec` from the local catalog.

        See `VulnerabilityService.query`. Releases absent from the catalog
        are returned as a `SkippedDependency`; unqueried releases return an
        empty result list.
        """
        if spec.is_skipped():
            return spec, []
        spec = cast(ResolvedDependency, spec)
        entry = self._catalog.get_version(spec.name, spec.version)
        if entry is None:
            skip_reason = (
                "Dependency not found in the local version catalog and could not be audited: "
                f"{spec.canonical_name} ({spec.version})"
            )
            logger.debug(skip_reason)
            return SkippedDependency(name=spec.name, skip_reason=skip_reason), []

        results: list[VulnerabilityResult] = []
        if entry.is_queried:
            results.extend(
                VulnerabilityResult(
                    id=cast(Any, vuln.id),
                    description=vuln.description,
                    fix_versions=[],
                    aliases=cast(Any, set(vuln.aliases)),
                    records=(
                        VulnerabilityRecord(
                            id=vuln.id,
                            aliases=vuln.aliases,
                            description=vuln.description,
                        ),
                    ),
                )
                for vuln in entry.vulnerabilities
            )
        return spec, results
