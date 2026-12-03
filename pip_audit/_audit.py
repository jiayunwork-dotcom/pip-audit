"""
Core auditing APIs.
"""

from __future__ import annotations

import logging
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from pip_audit._dependency_source import DependencySource, DependencySourceError
from pip_audit._dependency_source.pylock import PyLockPackage, PyLockSource
from pip_audit._fix import FixVersion, resolve_fix_versions_complete
from pip_audit._format.json import JsonFormat
from pip_audit._service import (
    Dependency,
    ResolvedDependency,
    VulnerabilityResult,
    VulnerabilityService,
)
from pip_audit._service.osv import OsvAuditRound, OsvCheck, OsvService
from pip_audit._state import AuditState

logger = logging.getLogger(__name__)

# The only host that public package artifacts may be downloaded from.
_PUBLIC_ARTIFACT_HOST = "files.pythonhosted.org"

# PEP 751 record keys that identify non-index (non-public) package sources.
_NON_PUBLIC_SOURCE_KEYS = ("vcs", "directory", "archive")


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


def _unique_vulnerabilities(vulns: list[VulnerabilityResult]) -> list[VulnerabilityResult]:
    """
    Collapse alias-overlapping vulnerability results into unique results.

    `PYSEC`-identified results are given priority over other results.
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


def _is_public_artifact_url(url: object) -> bool:
    """
    Return whether `url` is an HTTPS `files.pythonhosted.org` artifact URL.

    The URL must not carry any user information and must use the default
    HTTPS port (or no port at all).
    """
    if not isinstance(url, str):
        return False

    try:
        parsed = urlsplit(url)
        if parsed.scheme != "https":
            return False
        if parsed.hostname != _PUBLIC_ARTIFACT_HOST:
            return False
        if parsed.username is not None or parsed.password is not None:
            return False
        # `port` is a property that raises on an out-of-range value.
        port = parsed.port
    except ValueError:
        return False

    if port is not None and port != 443:
        return False
    return True


def _is_public_package(data: dict) -> bool:
    """
    Return whether a PEP 751 `packages` record describes a public package.

    A record is public only when it carries at least one `wheels` or `sdist`
    artifact and every artifact URL points at `files.pythonhosted.org` over
    HTTPS, without user information or a non-default port. Records with a
    `vcs`, `directory`, or `archive` source are never public. Markers are not
    considered.
    """
    if any(data.get(key) is not None for key in _NON_PUBLIC_SOURCE_KEYS):
        return False

    artifacts = list(data.get("wheels") or [])
    sdist = data.get("sdist")
    if sdist is not None:
        # The PEP 751 `sdist` is a single table, but tolerate a list here.
        if isinstance(sdist, list):
            artifacts.extend(sdist)
        else:
            artifacts.append(sdist)

    if not artifacts:
        return False

    for artifact in artifacts:
        if not isinstance(artifact, dict):
            return False
        if not _is_public_artifact_url(artifact.get("url")):
            return False

    return True


@dataclass(frozen=True)
class AuditOptions:
    """
    Settings the control the behavior of an `Auditor` instance.
    """

    dry_run: bool = False


@dataclass(frozen=True)
class CompleteAuditResult:
    """
    The outcome of a completeness-requiring OSV audit.

    `result` maps each audited dependency to the readable vulnerabilities in
    source order (skipped dependencies carry an empty list). `checks` lists
    every OSV query actually issued, in first-issued order. `fixes` holds the
    resolved fix versions when fixing was requested. `complete` is `False`
    when at least one query returned an incomplete response.
    """

    result: dict[Dependency, list[VulnerabilityResult]]
    checks: list[OsvCheck]
    fixes: list[FixVersion]
    complete: bool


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

    def audit(
        self, source: DependencySource
    ) -> Iterator[tuple[Dependency, list[VulnerabilityResult]]]:
        """
        Perform the auditing step, collecting dependencies from `source`.

        Individual vulnerability results are uniqued based on their `aliases` sets:
        any two results for the same dependency that share an alias are collapsed
        into a single result with a union of all aliases.

        `PYSEC`-identified results are given priority over other results.
        """
        specs = source.collect()

        if self._options.dry_run:
            # Drain the iterator in dry-run mode.
            logger.info(f"Dry run: would have audited {len(list(specs))} packages")
            yield from ()
        else:
            for dep, vulns in self._service.query_all(specs):
                yield dep, _unique_vulnerabilities(vulns)

    def audit_complete(
        self,
        source: DependencySource,
        *,
        jobs: int,
        fix: bool,
        state: AuditState = AuditState(),
    ) -> CompleteAuditResult:
        """
        Perform a completeness-requiring OSV audit.

        Each package's initial scan is issued through a shared `OsvAuditRound`
        that deduplicates queries by canonical name and equivalent version and
        keeps at most `jobs` queries in flight. Once a package's initial scan
        returns, its fix rechecks (when `fix` is `True`) proceed through the
        same round without waiting on other packages' initial scans.

        All queries complete before this method returns; nothing is written
        back to the dependency source. Readable vulnerabilities are retained
        even when one or more responses are incomplete.
        """
        if not isinstance(self._service, OsvService):
            raise ValueError("complete OSV auditing requires the OSV vulnerability service")
        if self._options.dry_run:
            raise ValueError("complete OSV auditing does not support dry runs")

        # Collect the full batch before contacting the service so that query
        # deduplication sees every package and version up front.
        specs = list(source.collect())

        round = OsvAuditRound(self._service, jobs=jobs)

        def audit_package(
            spec: Dependency,
        ) -> tuple[Dependency, list[VulnerabilityResult], list[FixVersion]]:
            """Audit one package, resolving its fixes through the round."""
            if spec.is_skipped():
                return spec, [], []
            assert isinstance(spec, ResolvedDependency)
            query_result = round.request(spec)
            vulns = _unique_vulnerabilities(query_result.vulns)
            package_fixes: list[FixVersion] = []
            if fix and vulns:
                # Rechecks run on this package's own thread and go through the
                # same round, so they reuse existing answers and only hold an
                # OSV job slot while the request is in flight. An incomplete
                # recheck stops this package's chain without blocking others.
                package_fixes = list(
                    resolve_fix_versions_complete(round, {spec: vulns}, state)
                )
            return spec, vulns, package_fixes

        try:
            # One thread per package keeps every package ready to issue its
            # next query; the round's job limit bounds the actual number of
            # OSV requests awaiting a response.
            if specs:
                with ThreadPoolExecutor(
                    max_workers=len(specs), thread_name_prefix="osv-audit"
                ) as executor:
                    audited = list(executor.map(audit_package, specs))
            else:
                audited = []

            result: dict[Dependency, list[VulnerabilityResult]] = {
                dep: vulns for dep, vulns, _ in audited
            }
            fixes: list[FixVersion] = [
                fix_version
                for _, _, package_fixes in audited
                for fix_version in package_fixes
            ]
            checks = round.checks()
            complete = all(check.complete for check in checks)
        finally:
            round.close()

        return CompleteAuditResult(
            result=result,
            checks=checks,
            fixes=fixes,
            complete=complete,
        )

    def audit_public(self, source: PyLockSource) -> list[dict]:
        """
        Audit only the public packages discovered in a set of lockfiles.

        The lockfiles are read in full before the vulnerability service is
        contacted, so this audit uses the data as it was read even if the
        lockfiles change while the service is being queried. Each public
        package/version pair (compared by canonicalized name and equivalent
        version) is queried at most once; records that can't be sent to the
        service are kept locally and reported as `withheld`.

        Returns a list of JSON-style records, matching the `dependencies`
        array of `pip-audit`'s JSON output, in lockfile path order with each
        lockfile's in-file order preserved. Every record has `name`,
        `version` (`null` when unspecified), `lockfile`, and `audit_status`
        fields; `audited` records additionally carry their `vulns`.

        Raises `ValueError` on any usage or input error, including unreadable
        or malformed lockfiles and unparseable package versions.
        """
        if self._options.dry_run:
            raise ValueError("public-only auditing does not support dry runs")
        if not isinstance(source, PyLockSource):
            raise ValueError("audit_public requires a PyLockSource dependency source")

        try:
            packages = source.read_packages()
        except DependencySourceError as e:
            raise ValueError(str(e)) from e

        @dataclass(frozen=True)
        class _Entry:
            package: PyLockPackage
            canonical_name: str
            version: Version | None

        entries: list[_Entry] = []
        for package in packages:
            canonical_name = canonicalize_name(package.name)
            version: Version | None = None
            if package.version is not None:
                try:
                    version = Version(package.version)
                except InvalidVersion as e:
                    raise ValueError(
                        f"{package.lockfile}: invalid version for package "
                        f"{package.name!r}: {package.version!r}"
                    ) from e
            entries.append(_Entry(package, canonical_name, version))

        # Any record that fails the public conditions withholds every record
        # that shares its canonicalized name, in any lockfile.
        withheld_names: set[str] = set()
        for entry in entries:
            if entry.version is None or not _is_public_package(entry.package.data):
                withheld_names.add(entry.canonical_name)

        # Query each canonical name/equivalent version pair at most once, and
        # only after the whole batch has been read.
        query_specs: dict[tuple[str, Version], ResolvedDependency] = {}
        for entry in entries:
            if entry.canonical_name in withheld_names or entry.version is None:
                continue
            key = (entry.canonical_name, entry.version)
            if key not in query_specs:
                query_specs[key] = ResolvedDependency(entry.package.name, entry.version)

        vulns_by_key: dict[tuple[str, Version], list[VulnerabilityResult]] = {}
        skipped_names: set[str] = set()
        for dep, vulns in self._service.query_all(iter(query_specs.values())):
            if dep.is_skipped():
                # A skipped result carries no version, so it withholds every
                # queried version of the package.
                skipped_names.add(dep.canonical_name)
                continue
            assert isinstance(dep, ResolvedDependency)
            key = (dep.canonical_name, dep.version)
            vulns_by_key[key] = _unique_vulnerabilities(vulns)

        json_format = JsonFormat(output_desc=True, output_aliases=True)
        records: list[dict] = []
        for entry in entries:
            record: dict = {
                "name": entry.package.name,
                "version": entry.package.version,
                "lockfile": entry.package.lockfile.name,
            }
            if entry.canonical_name in withheld_names or entry.version is None:
                record["audit_status"] = "withheld"
            elif entry.canonical_name in skipped_names:
                record["audit_status"] = "unavailable"
            else:
                key = (entry.canonical_name, entry.version)
                vulns = vulns_by_key.get(key)
                if vulns is None:
                    # The service didn't return a result for this package.
                    record["audit_status"] = "unavailable"
                else:
                    record["audit_status"] = "audited"
                    record["vulns"] = [json_format._format_vuln(v) for v in vulns]
            records.append(record)

        return records
