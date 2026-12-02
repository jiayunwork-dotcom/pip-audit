import json
from pathlib import Path

import pretend  # type: ignore
import pytest

import pip_audit._cli
from pip_audit._cli import (
    OutputFormatChoice,
    ProgressSpinnerChoice,
    VulnerabilityAliasChoice,
    VulnerabilityDescriptionChoice,
    VulnerabilityServiceChoice,
)


class TestOutputFormatChoice:
    def test_to_format_is_exhaustive(self):
        for choice in OutputFormatChoice:
            assert choice.to_format(False, False) is not None
            assert choice.to_format(True, True) is not None
            assert choice.to_format(False, True) is not None
            assert choice.to_format(True, False) is not None

    def test_str(self):
        for choice in OutputFormatChoice:
            assert str(choice) == choice.value


class TestVulnerabilityServiceChoice:
    def test_str(self):
        for choice in VulnerabilityServiceChoice:
            assert str(choice) == choice.value


class TestVulnerabilityDescriptionChoice:
    def test_to_bool_is_exhaustive(self):
        for choice in VulnerabilityDescriptionChoice:
            assert choice.to_bool(OutputFormatChoice.Json) in {True, False}

    def test_auto_to_bool_for_json(self):
        assert VulnerabilityDescriptionChoice.Auto.to_bool(OutputFormatChoice.Json) is True

    def test_str(self):
        for choice in VulnerabilityDescriptionChoice:
            assert str(choice) == choice.value


class TestVulnerabilityAliasChoice:
    def test_to_bool_is_exhaustive(self):
        for choice in VulnerabilityAliasChoice:
            assert choice.to_bool(OutputFormatChoice.Json) in {True, False}
            assert choice.to_bool(OutputFormatChoice.Markdown) in {True, False}
            assert choice.to_bool(OutputFormatChoice.Columns) in {True, False}
            assert choice.to_bool(OutputFormatChoice.CycloneDxJson) in {True, False}
            assert choice.to_bool(OutputFormatChoice.CycloneDxXml) in {True, False}

    def test_auto_to_bool_for_json(self):
        assert VulnerabilityAliasChoice.Auto.to_bool(OutputFormatChoice.Json) is True

    def test_str(self):
        for choice in VulnerabilityAliasChoice:
            assert str(choice) == choice.value


class TestProgressSpinnerChoice:
    def test_bool(self):
        assert bool(ProgressSpinnerChoice.On)
        assert not bool(ProgressSpinnerChoice.Off)

    def test_str(self):
        for choice in ProgressSpinnerChoice:
            assert str(choice) == choice.value


@pytest.mark.parametrize(
    "args, vuln_count, pkg_count, expected",
    [
        ([], 1, 1, "Found 1 known vulnerability in 1 package"),
        ([], 2, 1, "Found 2 known vulnerabilities in 1 package"),
        ([], 2, 2, "Found 2 known vulnerabilities in 2 packages"),
        (
            ["--ignore-vuln", "bar"],
            2,
            2,
            "Found 2 known vulnerabilities, ignored 1 in 2 packages",
        ),
        (["--fix"], 1, 1, "fixed 1 vulnerability in 1 package"),
        (["--fix"], 2, 1, "fixed 2 vulnerabilities in 1 package"),
        (["--fix"], 2, 2, "fixed 2 vulnerabilities in 2 packages"),
        ([], 0, 0, "No known vulnerabilities found"),
        (["--ignore-vuln", "bar"], 0, 1, "No known vulnerabilities found, 1 ignored"),
    ],
)
def test_plurals(capsys, monkeypatch, args, vuln_count, pkg_count, expected):
    dummysource = pretend.stub(fix=lambda a: None)
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)

    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args(args))

    result = [
        (
            pretend.stub(
                is_skipped=lambda: False,
                name="something" + str(i),
                canonical_name="something" + str(i),
                version=1,
            ),
            [
                pretend.stub(
                    fix_versions=[2],
                    id="foo",
                    aliases=set(),
                    has_any_id=lambda x: False,
                )
            ]
            * (vuln_count // pkg_count),
        )
        for i in range(pkg_count)
    ]

    if "--ignore-vuln" in args:
        result[0][1].append(pretend.stub(id="bar", aliases=set(), has_any_id=lambda x: True))

    auditor = pretend.stub(audit=lambda a: result)
    monkeypatch.setattr(pip_audit._cli, "Auditor", lambda *a, **kw: auditor)

    resolve_fix_versions = [
        pretend.stub(is_skipped=lambda: False, dep=spec, version=2) for spec, _ in result
    ]
    monkeypatch.setattr(pip_audit._cli, "resolve_fix_versions", lambda *a: resolve_fix_versions)

    try:
        pip_audit._cli.audit()
    except SystemExit:
        pass

    captured = capsys.readouterr()
    assert expected in captured.err


@pytest.mark.parametrize(
    "vuln_count, pkg_count, skip_count, print_format",
    [
        (1, 1, 0, True),
        (2, 1, 0, True),
        (2, 2, 0, True),
        (0, 0, 0, False),
        (0, 1, 0, False),
        # If there are no vulnerabilities but a dependency has been skipped, we
        # should print the formatted result
        (0, 0, 1, True),
    ],
)
def test_print_format(monkeypatch, vuln_count, pkg_count, skip_count, print_format):
    dummysource = pretend.stub(fix=lambda a: None)
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)

    dummyformat = pretend.stub(
        format=pretend.call_recorder(lambda _result, _fixes: None),
        is_manifest=False,
    )
    monkeypatch.setattr(pip_audit._cli, "ColumnsFormat", lambda *a, **kw: dummyformat)

    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args([]))

    result = [
        (
            pretend.stub(
                is_skipped=lambda: False,
                name="something" + str(i),
                canonical_name="something" + str(i),
                version=1,
            ),
            [
                pretend.stub(
                    fix_versions=[2],
                    id="foo",
                    aliases=set(),
                    has_any_id=lambda x: False,
                )
            ]
            * (vuln_count // pkg_count),
        )
        for i in range(pkg_count)
    ]
    result.extend(
        (
            pretend.stub(
                is_skipped=lambda: True,
                name="skipped " + str(i),
                canonical_name="skipped " + str(i),
                version=1,
                skip_reason="reason " + str(i),
            ),
            [],
        )
        for i in range(skip_count)
    )

    auditor = pretend.stub(audit=lambda a: result)
    monkeypatch.setattr(pip_audit._cli, "Auditor", lambda *a, **kw: auditor)

    resolve_fix_versions = [
        pretend.stub(is_skipped=lambda: False, dep=spec, version=2) for spec, _ in result
    ]
    monkeypatch.setattr(pip_audit._cli, "resolve_fix_versions", lambda *a: resolve_fix_versions)

    try:
        pip_audit._cli.audit()
    except SystemExit:
        pass

    assert bool(dummyformat.format.calls) == print_format


def test_environment_variable(monkeypatch):
    """Environment variables set before execution change CLI option default."""
    monkeypatch.setenv("PIP_AUDIT_DESC", "off")
    monkeypatch.setenv("PIP_AUDIT_FORMAT", "markdown")
    monkeypatch.setenv("PIP_AUDIT_OUTPUT", "/tmp/fake")
    monkeypatch.setenv("PIP_AUDIT_PROGRESS_SPINNER", "off")
    monkeypatch.setenv("PIP_AUDIT_VULNERABILITY_SERVICE", "osv")

    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args([]))
    args = pip_audit._cli._parse_args(parser, [])

    assert args.desc == VulnerabilityDescriptionChoice.Off
    assert args.format == OutputFormatChoice.Markdown
    assert args.output == Path("/tmp/fake")
    assert not args.progress_spinner
    assert args.vulnerability_service == VulnerabilityServiceChoice.Osv


def _run_cli(monkeypatch, args, capsys=None):
    """
    Invoke the CLI with `args`, returning the `SystemExit` code.

    When `capsys` is supplied, its captured output is drained first and the
    `(code, captured)` tuple is returned instead.
    """
    if capsys is not None:
        capsys.readouterr()
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args(args))
    try:
        pip_audit._cli.audit()
    except SystemExit as e:
        code = e.code
    else:
        code = 0
    if capsys is not None:
        return code, capsys.readouterr()
    return code


_PUBLIC_ONLY_BASE = ["--progress-spinner", "off", "--locked", "--public-only", "-f", "json"]


@pytest.mark.parametrize(
    "extra_args",
    [
        ["--public-only", "-f", "json"],  # without --locked
        ["--locked", "--public-only", "-f", "json"],  # without a directory
        _PUBLIC_ONLY_BASE + ["--fix"],
        _PUBLIC_ONLY_BASE + ["--dry-run"],
        ["--progress-spinner", "off", "--locked", "--public-only"],  # non-JSON format
        _PUBLIC_ONLY_BASE + ["--requirement", "requirements.txt"],
    ],
)
def test_public_only_usage_errors(monkeypatch, tmp_path, extra_args):
    # Every usage error exits with code 2, argparse-style.
    assert _run_cli(monkeypatch, extra_args + [str(tmp_path)]) == 2


def test_public_only_bad_and_empty_directory(monkeypatch, tmp_path):
    missing = tmp_path / "does-not-exist"
    assert _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(missing)]) == 2

    assert _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(tmp_path)]) == 2


def test_public_only_lockfile_error_exits_2(monkeypatch, tmp_path):
    (tmp_path / "pylock.bad.toml").write_text("this = = = not valid toml\n")
    assert _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(tmp_path)]) == 2


def _public_only_records(monkeypatch, directory, *, vulns=None, skip=None, omit=None):
    from pip_audit._service.interface import VulnerabilityService

    class FakeService(VulnerabilityService):
        def query(self, spec):
            from pip_audit._service import SkippedDependency

            if spec.canonical_name in (skip or set()):
                return SkippedDependency(spec.name, "not found"), []
            return spec, list((vulns or {}).get(spec.canonical_name, []))

        def query_all(self, specs):
            for spec in specs:
                if spec.canonical_name in (omit or set()):
                    continue
                yield self.query(spec)

    monkeypatch.setattr(pip_audit._cli, "PyPIService", lambda **kw: FakeService())
    return FakeService


def test_public_only_audit_output_and_exit_codes(monkeypatch, tmp_path, capsys, asset):
    import shutil

    shutil.copy(asset("pylock.basic.toml"), tmp_path / "pylock.basic.toml")
    shutil.copy(asset("pylock.skipped.toml"), tmp_path / "pylock.skipped.toml")

    # No vulnerabilities: everything available is audited cleanly; the
    # versionless attrs record withholds all attrs records.
    _public_only_records(monkeypatch, tmp_path)
    code, captured = _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(tmp_path)], capsys)
    assert code == 0
    payload = json.loads(captured.out)
    assert payload == {
        "dependencies": [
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
    }

    # A vulnerability or an unavailable package both force exit code 1.
    from pip_audit._service.interface import VulnerabilityResult

    vuln = VulnerabilityResult(id="PYSEC-1", description="fake", fix_versions=[], aliases=set())
    _public_only_records(monkeypatch, tmp_path, vulns={"cattrs": [vuln]})
    assert _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(tmp_path)], capsys)[0] == 1

    _public_only_records(monkeypatch, tmp_path, skip={"numpy"})
    assert _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(tmp_path)], capsys)[0] == 1

    # Withheld-only packages don't make the run incomplete: exit 0.
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    shutil.copy(asset("pylock.skipped.toml"), clean_dir / "pylock.skipped.toml")
    _public_only_records(monkeypatch, clean_dir)
    code, captured = _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(clean_dir)], capsys)
    assert code == 0
    payload = json.loads(captured.out)
    assert payload["dependencies"] == [
        {
            "name": "attrs",
            "version": None,
            "lockfile": "pylock.skipped.toml",
            "audit_status": "withheld",
        }
    ]


def test_public_only_orders_lockfiles_by_name(monkeypatch, tmp_path, capsys, asset):
    import shutil

    shutil.copy(asset("pylock.skipped.toml"), tmp_path / "pylock.z-last.toml")
    shutil.copy(asset("pylock.basic.toml"), tmp_path / "pylock.a-first.toml")
    _public_only_records(monkeypatch, tmp_path)

    code, captured = _run_cli(monkeypatch, _PUBLIC_ONLY_BASE + [str(tmp_path)], capsys)
    assert code == 0
    payload = json.loads(captured.out)
    lockfiles = [dep["lockfile"] for dep in payload["dependencies"]]
    assert lockfiles == [
        "pylock.a-first.toml",
        "pylock.a-first.toml",
        "pylock.a-first.toml",
        "pylock.z-last.toml",
    ]
