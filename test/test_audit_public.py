"""
Tests for `Auditor.audit_public`, the public-only lockfile auditing workflow.
"""

from pathlib import Path

import pytest
from packaging.version import Version

from pip_audit._audit import AuditOptions, Auditor, _is_public_artifact_url, _is_public_package
from pip_audit._dependency_source.pylock import PyLockSource
from pip_audit._service import ResolvedDependency, SkippedDependency, VulnerabilityResult
from pip_audit._service.interface import VulnerabilityService

_PYPI_URL = "https://files.pythonhosted.org/packages/ab/cd/pkg-1.0-py3-none-any.whl"


def _lockfile(directory: Path, name: str, packages: str) -> Path:
    path = directory / name
    path.write_text(f"lock-version = '1.0'\n{packages}")
    return path


def _package(
    name: str,
    version: str | None = "1.0.0",
    *,
    url: str | None = _PYPI_URL,
    extra: str = "",
    sdist: bool = False,
) -> str:
    lines = ["[[packages]]", f"name = '{name}'"]
    if version is not None:
        lines.append(f"version = '{version}'")
    if extra:
        lines.append(extra)
    if url is not None:
        if sdist:
            lines.append(f"sdist = {{ url = '{url}' }}")
        else:
            lines.append(f"wheels = [{{ url = '{url}' }}]")
    return "\n".join(lines) + "\n"


class RecordingService(VulnerabilityService):
    """
    A service that records each queried dependency and can return vulns or
    skip results per canonical name.
    """

    def __init__(
        self,
        vulns: dict[str, list[VulnerabilityResult]] | None = None,
        skip: set[str] | None = None,
        omit: set[str] | None = None,
    ) -> None:
        self.queries: list[tuple[str, str]] = []
        self._vulns = vulns or {}
        self._skip = skip or set()
        self._omit = omit or set()

    def query(self, spec: ResolvedDependency):
        self.queries.append((spec.canonical_name, str(spec.version)))
        if spec.canonical_name in self._skip:
            return SkippedDependency(spec.name, "not found"), []
        return spec, list(self._vulns.get(spec.canonical_name, []))

    def query_all(self, specs):
        for spec in specs:
            if spec.canonical_name in self._omit:
                continue
            yield self.query(spec)


VULN = VulnerabilityResult(
    id="PYSEC-2025-9999",
    description="a fake vulnerability",
    fix_versions=[Version("2.0.0")],
    aliases={"CVE-2025-9999"},
)
VULN_JSON = {
    "id": "PYSEC-2025-9999",
    "fix_versions": ["2.0.0"],
    "aliases": ["CVE-2025-9999"],
    "description": "a fake vulnerability",
}


class TestAuditPublicAssets:
    def test_basic_and_skipped(self, asset):
        basic = asset("pylock.basic.toml")
        skipped = asset("pylock.skipped.toml")
        service = RecordingService(vulns={"attrs": [VULN]})

        records = Auditor(service).audit_public(PyLockSource([basic, skipped]))

        assert records == [
            {
                "name": "attrs",
                "version": "25.1.0",
                "lockfile": "pylock.basic.toml",
                "audit_status": "withheld",
            },
            {
                "name": "cattrs",
                "version": "24.1.2",
                "lockfile": "pylock.basic.toml",
                "audit_status": "audited",
                "vulns": [],
            },
            {
                "name": "numpy",
                "version": "2.2.3",
                "lockfile": "pylock.basic.toml",
                "audit_status": "audited",
                "vulns": [],
            },
            {
                "name": "attrs",
                "version": None,
                "lockfile": "pylock.skipped.toml",
                "audit_status": "withheld",
            },
        ]
        # attrs is withheld entirely, so its vulns never leave the machine.
        assert service.queries == [("cattrs", "24.1.2"), ("numpy", "2.2.3")]

    def test_audited_vulns_match_json_shape(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.toml", _package("pkg", "1.0.0"))
        service = RecordingService(vulns={"pkg": [VULN]})

        records = Auditor(service).audit_public(PyLockSource([lockfile]))

        assert records == [
            {
                "name": "pkg",
                "version": "1.0.0",
                "lockfile": "pylock.toml",
                "audit_status": "audited",
                "vulns": [VULN_JSON],
            }
        ]

    def test_paths_order_and_in_file_order(self, tmp_path):
        first = _lockfile(tmp_path, "pylock.z-first.toml", _package("zzz"))
        second = _lockfile(
            tmp_path,
            "pylock.a-second.toml",
            _package("aaa") + _package("bbb"),
        )
        service = RecordingService()

        records = Auditor(service).audit_public(PyLockSource([first, second]))

        assert [r["name"] for r in records] == ["zzz", "aaa", "bbb"]
        assert [r["lockfile"] for r in records] == [
            "pylock.z-first.toml",
            "pylock.a-second.toml",
            "pylock.a-second.toml",
        ]

    def test_equivalent_versions_queried_once_but_reported_twice(self, tmp_path):
        lockfile = _lockfile(
            tmp_path,
            "pylock.toml",
            _package("pkg", "1.0") + _package("pkg", "1.0.0"),
        )
        service = RecordingService(vulns={"pkg": [VULN]})

        records = Auditor(service).audit_public(PyLockSource([lockfile]))

        assert service.queries == [("pkg", "1.0")]
        assert [r["version"] for r in records] == ["1.0", "1.0.0"]
        assert all(r["audit_status"] == "audited" for r in records)
        assert all(r["vulns"] == [VULN_JSON] for r in records)

    def test_service_skipped_and_omitted_are_unavailable(self, tmp_path):
        lockfile = _lockfile(
            tmp_path,
            "pylock.toml",
            _package("skipped-pkg") + _package("omitted-pkg") + _package("ok-pkg"),
        )
        service = RecordingService(skip={"skipped-pkg"}, omit={"omitted-pkg"})

        records = Auditor(service).audit_public(PyLockSource([lockfile]))

        assert {r["name"]: r["audit_status"] for r in records} == {
            "skipped-pkg": "unavailable",
            "omitted-pkg": "unavailable",
            "ok-pkg": "audited",
        }
        for record in records:
            if record["audit_status"] != "audited":
                assert "vulns" not in record

    def test_service_reordering_is_attributed_by_package_version(self, tmp_path):
        lockfile = _lockfile(
            tmp_path,
            "pylock.toml",
            _package("aaa") + _package("bbb") + _package("ccc"),
        )

        class ReversingService(RecordingService):
            def query_all(self, specs):
                specs = list(specs)
                for spec in reversed(specs):
                    yield self.query(spec)

        records = Auditor(ReversingService()).audit_public(PyLockSource([lockfile]))

        assert [(r["name"], r["audit_status"]) for r in records] == [
            ("aaa", "audited"),
            ("bbb", "audited"),
            ("ccc", "audited"),
        ]


class TestWithheldConditions:
    @pytest.mark.parametrize(
        ("url", "public"),
        [
            ("https://files.pythonhosted.org/packages/x/y/z.whl", True),
            ("https://files.pythonhosted.org:443/packages/z.whl", True),
            ("http://files.pythonhosted.org/z.whl", False),
            ("https://files.pythonhosted.org:8443/z.whl", False),
            ("https://user@files.pythonhosted.org/z.whl", False),
            ("https://user:pass@files.pythonhosted.org/z.whl", False),
            ("https://evil.example.com/z.whl", False),
            ("https://files.pythonhosted.org.evil.com/z.whl", False),
            ("https://[not-ipv6]/z.whl", False),
            ("https://files.pythonhosted.org:999999/z.whl", False),
            ("not a url", False),
        ],
    )
    def test_artifact_url_rules(self, url, public):
        assert _is_public_artifact_url(url) is public

    def test_non_string_urls_are_not_public(self):
        assert _is_public_artifact_url(None) is False
        assert _is_public_artifact_url(42) is False

    @pytest.mark.parametrize(
        ("data", "public"),
        [
            ({"wheels": [{"url": _PYPI_URL}]}, True),
            ({"sdist": {"url": _PYPI_URL}}, True),
            ({"sdist": [{"url": _PYPI_URL}]}, True),
            ({"sdist": [{"url": "http://files.pythonhosted.org/s.tar.gz"}]}, False),
            ({}, False),
            ({"wheels": []}, False),
            ({"wheels": [{"url": "http://files.pythonhosted.org/z"}]}, False),
            ({"wheels": [{"url": "https://evil.example.com/z"}]}, False),
            ({"wheels": [{}]}, False),
            ({"wheels": "oops"}, False),
            ({"wheels": [{"url": _PYPI_URL}], "vcs": "git+https://example.com/r"}, False),
            ({"wheels": [{"url": _PYPI_URL}], "directory": "subdir"}, False),
            ({"wheels": [{"url": _PYPI_URL}], "archive": "https://example.com/a.zip"}, False),
            (
                {
                    "wheels": [{"url": _PYPI_URL}],
                    "sdist": {"url": "http://files.pythonhosted.org/s.tar.gz"},
                },
                False,
            ),
            # Markers are irrelevant to public eligibility.
            ({"wheels": [{"url": _PYPI_URL}], "marker": "sys_platform == 'win32'"}, True),
        ],
    )
    def test_package_record_rules(self, data, public):
        assert _is_public_package(data) is public

    @pytest.mark.parametrize(
        "package_text",
        [
            _package("pkg", url="http://files.pythonhosted.org/z.whl"),
            _package("pkg", url="https://evil.example.com/z.whl"),
            _package("pkg", url="https://user@files.pythonhosted.org/z.whl"),
            _package("pkg", url=None),
            _package("pkg", extra="vcs = 'git+https://example.com/r'"),
            _package("pkg", extra="directory = 'subdir'"),
            _package("pkg", extra="archive = 'https://example.com/a.zip'"),
            _package("pkg", version=None),
        ],
    )
    def test_non_public_records_are_withheld_and_not_queried(self, tmp_path, package_text):
        lockfile = _lockfile(tmp_path, "pylock.toml", package_text)
        service = RecordingService()

        records = Auditor(service).audit_public(PyLockSource([lockfile]))

        assert records[0]["audit_status"] == "withheld"
        assert "vulns" not in records[0]
        assert service.queries == []

    def test_sdist_only_records_are_public(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.toml", _package("pkg", sdist=True))
        service = RecordingService()

        records = Auditor(service).audit_public(PyLockSource([lockfile]))

        assert records[0]["audit_status"] == "audited"

    def test_one_non_public_record_withholds_same_name_everywhere(self, tmp_path):
        good = _lockfile(
            tmp_path,
            "pylock.good.toml",
            _package("My.Internal_Pkg", "1.0") + _package("other", "1.0"),
        )
        bad = _lockfile(
            tmp_path,
            "pylock.bad.toml",
            _package("my-internal-pkg", "2.0", url="https://internal.example.com/x.whl"),
        )
        service = RecordingService()

        records = Auditor(service).audit_public(PyLockSource([good, bad]))

        internal = [r for r in records if r["name"].lower().startswith("my.")]
        assert all(r["audit_status"] == "withheld" for r in internal)
        assert service.queries == [("other", "1.0")]

    def test_missing_version_withholds_without_round_error(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.toml", _package("pkg", version=None))
        service = RecordingService()

        records = Auditor(service).audit_public(PyLockSource([lockfile]))

        assert records == [
            {
                "name": "pkg",
                "version": None,
                "lockfile": "pylock.toml",
                "audit_status": "withheld",
            }
        ]


class TestAuditPublicErrors:
    def test_unparseable_version_raises_value_error(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.toml", _package("pkg", "not a version"))
        with pytest.raises(ValueError, match="invalid version for package 'pkg'"):
            Auditor(RecordingService()).audit_public(PyLockSource([lockfile]))

    def test_unreadable_lockfile_raises_value_error(self, tmp_path):
        source = PyLockSource([tmp_path / "pylock.missing.toml"])
        with pytest.raises(ValueError, match="could not read lockfile"):
            Auditor(RecordingService()).audit_public(source)

    def test_malformed_lockfile_raises_value_error(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.bad.toml", "")
        lockfile.write_text("this = = = not valid toml\n")
        with pytest.raises(ValueError, match="invalid TOML in lockfile"):
            Auditor(RecordingService()).audit_public(PyLockSource([lockfile]))

    def test_wrong_source_type_raises_value_error(self):
        with pytest.raises(ValueError, match="requires a PyLockSource"):
            Auditor(RecordingService()).audit_public(object())

    def test_dry_run_raises_value_error(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.toml", _package("pkg"))
        with pytest.raises(ValueError, match="does not support dry runs"):
            Auditor(RecordingService(), AuditOptions(dry_run=True)).audit_public(
                PyLockSource([lockfile])
            )


class TestAuditPublicBatching:
    def test_full_batch_is_read_before_any_service_call(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.toml", _package("pkg"))
        log: list[str] = []

        class LoggingSource(PyLockSource):
            def read_packages(self):
                log.append("read")
                return super().read_packages()

        class LoggingService(RecordingService):
            def query_all(self, specs):
                log.append("query")
                yield from super().query_all(specs)

        Auditor(LoggingService()).audit_public(LoggingSource([lockfile]))

        assert log == ["read", "query"]

    def test_lockfile_changes_during_service_call_do_not_affect_round(self, tmp_path):
        lockfile = _lockfile(tmp_path, "pylock.toml", _package("original-pkg"))

        class MutatingService(RecordingService):
            def query_all(self, specs):
                lockfile.write_text("this = = = invalid toml\n")
                yield from super().query_all(specs)

        records = Auditor(MutatingService()).audit_public(PyLockSource([lockfile]))

        assert [r["name"] for r in records] == ["original-pkg"]
        assert records[0]["audit_status"] == "audited"
