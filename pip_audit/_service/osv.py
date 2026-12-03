"""
Functionality for using the [OSV](https://osv.dev/) API as a `VulnerabilityService`.
"""

from __future__ import annotations

import json
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import requests
from packaging.version import Version

from pip_audit._cache import caching_session
from pip_audit._service.interface import (
    ConnectionError,
    Dependency,
    ResolvedDependency,
    ServiceError,
    VulnerabilityResult,
    VulnerabilityService,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class OsvQueryResult:
    """
    The result of a single OSV query in a completeness-requiring audit.

    `vulns` holds every vulnerability that could be read from the response,
    including when the response is incomplete. `complete` is `False` when the
    response contains an advisory that pip-audit cannot fully interpret
    (an unsupported schema major version, or an advisory missing its
    `affected` list); such a response must not be treated as an exhaustive
    "no vulnerabilities" answer.
    """

    vulns: list[VulnerabilityResult]
    complete: bool


@dataclass(frozen=True)
class OsvCheck:
    """
    A record of one OSV query actually issued during an audit round.

    `name` is the dependency's canonical name and `version` is the version
    string used when the query was first issued (equivalent versions share a
    single query and therefore a single record). `complete` mirrors the
    completeness of the query response.
    """

    name: str
    version: str
    complete: bool


def _parse_osv_vulns(
    response_json: dict[str, Any], canonical_name: str, *, require_complete: bool
) -> tuple[list[VulnerabilityResult], bool]:
    """
    Parse an OSV query response into vulnerability results.

    When `require_complete` is `False`, advisories that pip-audit cannot fully
    interpret are skipped, matching the historical behavior. When it is
    `True`, the readable vulnerabilities are still returned but `complete` is
    set to `False` so that the caller can treat the response as incomplete.

    An empty response (`{}`) or one whose `vulns` list is empty represents a
    fully-observed, vulnerability-free result.
    """
    # If the response is empty, that means that the package/version pair doesn't have any
    # associated vulnerabilities
    #
    # In that case, return an empty list
    if not response_json:
        return [], True

    results: list[VulnerabilityResult] = []
    complete = True

    vuln: dict[str, Any]
    for vuln in response_json["vulns"]:
        # Sanity check: only the v1 schema is specified at the moment,
        # and the code below probably won't work with future incompatible
        # schemas without additional changes.
        # The absence of a schema is treated as 1.0.0, per the OSV spec.
        schema_version = Version(vuln.get("schema_version", "1.0.0"))
        if schema_version.major != 1:
            logger.warning(f"Unsupported OSV schema version: {schema_version}")
            if require_complete:
                complete = False
            continue

        id = vuln["id"]

        # If the vulnerability has been withdrawn, we skip it entirely.
        withdrawn_at = vuln.get("withdrawn")
        if withdrawn_at is not None:
            logger.debug(f"OSV vuln entry '{id}' marked as withdrawn at {withdrawn_at}")
            continue

        # The summary is intended to be shorter, so we prefer it over
        # details, if present. However, neither is required.
        description = vuln.get("summary")
        if description is None:
            description = vuln.get("details")
        if description is None:
            description = "N/A"

        # The "summary" field should be a single line, but "details" might
        # be multiple (Markdown-formatted) lines. So, we normalize our
        # description into a single line (and potentially break the Markdown
        # formatting in the process).
        description = description.replace("\n", " ")

        # OSV doesn't mandate this field either. There's very little we
        # can do without it, so we skip any results that are missing it.
        affecteds = vuln.get("affected")
        if affecteds is None:
            logger.warning(f"OSV vuln entry '{id}' is missing 'affected' list")
            if require_complete:
                complete = False
            continue

        fix_versions: list[Version] = []
        for affected in affecteds:
            pkg = affected["package"]
            # We only care about PyPI versions
            if pkg["name"] == canonical_name and pkg["ecosystem"] == "PyPI":
                for ranges in affected.get("ranges", []):
                    if ranges["type"] == "ECOSYSTEM":
                        # Filter out non-fix versions
                        fix_version_strs = [
                            version["fixed"]
                            for version in ranges["events"]
                            if "fixed" in version
                        ]
                        # Convert them to version objects
                        fix_versions = [
                            Version(version_str) for version_str in fix_version_strs
                        ]
                        break

        # The ranges aren't guaranteed to come in chronological order
        fix_versions.sort()

        results.append(
            VulnerabilityResult.create(
                ids=[id, *vuln.get("aliases", [])],
                description=description,
                fix_versions=fix_versions,
                published=VulnerabilityService._parse_rfc3339(vuln.get("published")),
            )
        )

    return results, complete


class OsvService(VulnerabilityService):
    """
    An implementation of `VulnerabilityService` that uses OSV to provide Python
    package vulnerability information.
    """

    DEFAULT_OSV_URL = "https://api.osv.dev/v1/query"

    def __init__(
        self,
        cache_dir: Path | None = None,
        timeout: int | None = None,
        osv_url: str = DEFAULT_OSV_URL,
    ):
        """
        Create a new `OsvService`.

        `cache_dir` is an optional cache directory to use, for caching and reusing OSV API
        requests. If `None`, `pip-audit` will use its own internal caching directory.

        `timeout` is an optional argument to control how many seconds the component should wait for
        responses to network requests.
        """
        self.session = caching_session(cache_dir, use_pip=False)
        self.timeout = timeout
        self.osv_url = osv_url

    def _post_query(self, spec: ResolvedDependency) -> dict[str, Any]:
        """
        Send a single OSV query for `spec`, returning the decoded response.
        """
        query = {
            "package": {"name": spec.canonical_name, "ecosystem": "PyPI"},
            "version": str(spec.version),
        }
        try:
            response: requests.Response = self.session.post(
                url=self.osv_url,
                data=json.dumps(query),
                timeout=self.timeout,
            )
            response.raise_for_status()
        except requests.ConnectTimeout:
            raise ConnectionError("Could not connect to OSV's vulnerability feed")
        except requests.HTTPError as http_error:
            raise ServiceError from http_error

        return cast(dict[str, Any], response.json())

    def query(self, spec: Dependency) -> tuple[Dependency, list[VulnerabilityResult]]:
        """
        Queries OSV for the given `Dependency` specification.

        See `VulnerabilityService.query`.
        """
        if spec.is_skipped():
            return spec, []
        spec = cast(ResolvedDependency, spec)

        response_json = self._post_query(spec)
        results, _ = _parse_osv_vulns(
            response_json, spec.canonical_name, require_complete=False
        )
        return spec, results

    def query_complete(self, spec: ResolvedDependency) -> OsvQueryResult:
        """
        Query OSV for `spec`, retaining readable vulnerabilities while
        reporting whether the response was complete.

        A response is incomplete when it carries an advisory whose schema
        major version pip-audit does not understand, or an advisory that
        omits its `affected` list. Withdrawn advisories do not affect
        completeness.
        """
        response_json = self._post_query(spec)
        vulns, complete = _parse_osv_vulns(
            response_json, spec.canonical_name, require_complete=True
        )
        return OsvQueryResult(vulns=vulns, complete=complete)


class OsvAuditRound:
    """
    A single completeness-requiring audit round against an `OsvService`.

    A round owns every OSV query issued by one `pip-audit` invocation. Each
    canonical package/equivalent-version pair is queried at most once: the
    first caller's answer is shared with every later caller, including
    callers that arrive while the query is still in flight. At most `jobs`
    queries are awaiting an OSV response at any time.

    The records returned by `checks` follow the order in which queries were
    first issued, covering both initial scans and fix rechecks. Each
    instance is an independent round with its own query state.
    """

    def __init__(self, service: OsvService, jobs: int = 1):
        """
        Create a new round bound to `service`, allowing at most `jobs`
        requests to await an OSV response simultaneously.
        """
        if jobs < 1:
            raise ValueError("the number of OSV jobs must be a positive integer")
        self._service = service
        self._jobs = jobs
        self._slots = threading.BoundedSemaphore(jobs)
        self._state_lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="osv")
        # The event for a key is created when the query is first issued and
        # set once the response (or a failure) has been recorded.
        self._pending: dict[tuple[str, Version], threading.Event] = {}
        self._results: dict[tuple[str, Version], OsvQueryResult] = {}
        self._errors: dict[tuple[str, Version], BaseException] = {}
        # The version string first used to query each key; equivalent
        # versions reuse the original query and its recorded string.
        self._version_strs: dict[tuple[str, Version], str] = {}
        self._checks: list[OsvCheck] = []

    def request(self, spec: ResolvedDependency) -> OsvQueryResult:
        """
        Return the `OsvQueryResult` for `spec`, issuing the query at most
        once per round.

        The query is deduplicated by canonical name and equivalent version.
        When an equivalent query has already been issued in this round, its
        first version string is reused in the `checks` record.
        """
        if spec.is_skipped():
            raise ValueError("skipped dependencies cannot be queried in an OSV audit round")

        key = (spec.canonical_name, spec.version)
        with self._state_lock:
            event = self._pending.get(key)
            if event is None:
                event = threading.Event()
                self._pending[key] = event
                self._version_strs[key] = str(spec.version)
                self._checks.append(
                    OsvCheck(
                        name=key[0],
                        version=str(spec.version),
                        complete=False,
                    )
                )
                self._executor.submit(self._run_query, spec)

        # Wait outside the lock; the response may come from an in-flight
        # query that another caller started.
        event.wait()
        with self._state_lock:
            error = self._errors.get(key)
            if error is not None:
                raise error
            return self._results[key]

    def _run_query(self, spec: ResolvedDependency) -> None:
        key = (spec.canonical_name, spec.version)
        try:
            # Only the HTTP round trip counts against the per-round job
            # limit, so a package whose initial scan has returned can begin
            # its rechecks as soon as a slot is free.
            self._slots.acquire()
            try:
                result = self._service.query_complete(spec)
            finally:
                self._slots.release()
        except BaseException as exc:
            # Unblock every waiter and hand them the original failure.
            with self._state_lock:
                self._errors[key] = exc
                self._pending[key].set()
            raise

        with self._state_lock:
            self._results[key] = result
            check_index = next(
                i
                for i, check in enumerate(self._checks)
                if check.name == key[0] and check.version == self._version_strs[key]
            )
            self._checks[check_index] = OsvCheck(
                name=key[0],
                version=self._version_strs[key],
                complete=result.complete,
            )
            self._pending[key].set()

    def checks(self) -> list[OsvCheck]:
        """
        Return the records of every query issued in this round, in
        first-issued order.
        """
        with self._state_lock:
            return list(self._checks)

    def close(self) -> None:
        """
        Release the round's worker threads.
        """
        self._executor.shutdown(wait=True)

    def __enter__(self) -> OsvAuditRound:
        """Return the round itself for use as a context manager."""
        return self

    def __exit__(self, _exc_type: Any, _exc_value: Any, _exc_traceback: Any) -> None:
        """Release the round's worker threads on context exit."""
        self.close()
