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
        format=pretend.call_recorder(lambda _result, _fixes, _plan=None: None),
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


# ---------------------------------------------------------------------------
# Scoped, time-limited vulnerability policy
# ---------------------------------------------------------------------------

AUDIT_TIME = "2026-11-28T00:00:00Z"


def _policy_document(entries):
    return {"schema_version": 1, "entries": entries}


def _entry(id_="e1", package="foo", versions=">=0", vulns=("V",), decision="exempt"):
    return {
        "id": id_,
        "package": package,
        "versions": versions,
        "vulnerabilities": list(vulns),
        "decision": decision,
        "reason": "risk accepted",
        "expires": "2030-01-01T00:00:00Z",
    }


def _policy_vuln(id_, aliases=()):
    return pretend.stub(
        id=id_,
        aliases=set(aliases),
        description="",
        fix_versions=[],
        records=None,
        policy=None,
        has_any_id=lambda ignored, id_=id_: id_ in ignored,
    )


def _policy_audit_result():
    from pip_audit._service.interface import (
        PolicyMatch,
        VulnerabilityDisposition,
    )

    def vuln(id_, aliases, disposition, policy_id):
        return pretend.stub(
            id=id_,
            aliases=set(aliases),
            description="",
            fix_versions=[],
            records=None,
            policy=PolicyMatch(group=id_, disposition=disposition, policy_id=policy_id),
            has_any_id=lambda ignored: False,
        )

    dep = pretend.stub(
        is_skipped=lambda: False,
        name="foo",
        canonical_name="foo",
        version=1,
    )
    return [
        (
            dep,
            [
                vuln("V", (), VulnerabilityDisposition.Exempt, "e1"),
                vuln("W", (), VulnerabilityDisposition.Unmatched, None),
            ],
        )
    ]


def _run_policy_cli(monkeypatch, tmp_path, policy_doc, extra_args=None):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(policy_doc))
    dummysource = pretend.stub(fix=lambda a: None)
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)
    auditor = pretend.stub(audit=lambda a: _policy_audit_result())
    monkeypatch.setattr(pip_audit._cli, "Auditor", lambda *a, **kw: auditor)
    monkeypatch.setattr(pip_audit._cli, "resolve_fix_versions", lambda *a, **kw: [])

    args = [
        "--audit-policy",
        str(policy_path),
        "--audit-time",
        AUDIT_TIME,
        "--format",
        "json",
        "--progress-spinner",
        "off",
        "-o",
        "stdout",
    ] + list(extra_args or [])
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args(args))
    code = 0
    try:
        pip_audit._cli.audit()
    except SystemExit as e:
        code = e.code
    return code


def test_cli_policy_exempted_counts_and_exit(capsys, monkeypatch, tmp_path):
    code = _run_policy_cli(monkeypatch, tmp_path, _policy_document([_entry()]))
    captured = capsys.readouterr()
    assert code == 1  # W is still unexempted
    assert "Found 1 known vulnerability" in captured.err
    assert "exempted 1" in captured.err
    report = json.loads(captured.out.strip().splitlines()[-1])
    assert report["policy"]["exempted"] == 1
    assert report["policy"]["unexempted"] == 1


def test_cli_policy_all_exempted_exits_zero(capsys, monkeypatch, tmp_path):
    from pip_audit._service.interface import PolicyMatch, VulnerabilityDisposition

    def _only_exempted_audit():
        from packaging.version import Version

        from pip_audit._service.interface import ResolvedDependency

        dep = ResolvedDependency("foo", Version("1.0"))
        return [
            (
                dep,
                [
                    pretend.stub(
                        id="V",
                        aliases=set(),
                        description="",
                        fix_versions=[],
                        records=None,
                        policy=PolicyMatch(
                            group="V",
                            disposition=VulnerabilityDisposition.Exempt,
                            policy_id="e1",
                        ),
                        has_any_id=lambda ignored: False,
                    )
                ],
            )
        ]

    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(_policy_document([_entry()])))
    dummysource = pretend.stub(fix=lambda a: None)
    monkeypatch.setattr(pip_audit._cli, "PipSource", lambda *a, **kw: dummysource)
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        lambda *a, **kw: pretend.stub(audit=lambda a: _only_exempted_audit()),
    )
    monkeypatch.setattr(pip_audit._cli, "resolve_fix_versions", lambda *a, **kw: [])

    parser = pip_audit._cli._parser()
    args = [
        "--audit-policy",
        str(policy_path),
        "--audit-time",
        AUDIT_TIME,
        "--format",
        "json",
        "--progress-spinner",
        "off",
        "-o",
        "stdout",
    ]
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args(args))
    code = 0
    try:
        pip_audit._cli.audit()
    except SystemExit as e:
        code = e.code
    captured = capsys.readouterr()
    assert code == 0
    assert "No known vulnerabilities found, 1 exempted" in captured.err
    report = json.loads(captured.out.strip().splitlines()[-1])
    # The waived group is still reported, not erased.
    assert report["dependencies"][0]["vulns"][0]["disposition"] == "exempt"
    assert report["policy"]["unexempted"] == 0


@pytest.mark.parametrize(
    "document, message",
    [
        ({"entries": [_entry(), _entry()]}, "duplicate policy entry id"),
        ({"entries": [_entry(versions="!!bad")]}, "invalid version range"),
        ({"entries": [{"id": "x"}]}, "'package'"),
    ],
)
def test_cli_bad_policy_is_fatal_before_audit(monkeypatch, tmp_path, document, message):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(document))
    # If the auditor is constructed/used we have failed the "reject before
    # executing" requirement.
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        pretend.raiser(AssertionError("auditor must not be constructed")),
    )
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(
        pip_audit._cli,
        "_parse_args",
        lambda *a: parser.parse_args(
            [
                "--audit-policy",
                str(policy_path),
                "--audit-time",
                AUDIT_TIME,
                "--progress-spinner",
                "off",
            ]
        ),
    )
    with pytest.raises(SystemExit) as exc:
        pip_audit._cli.audit()
    assert exc.value.code == 1


def test_cli_policy_requires_audit_time(monkeypatch, tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(_policy_document([_entry()])))
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        pretend.raiser(AssertionError("auditor must not be constructed")),
    )
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(
        pip_audit._cli,
        "_parse_args",
        lambda *a: parser.parse_args(
            ["--audit-policy", str(policy_path), "--progress-spinner", "off"]
        ),
    )
    with pytest.raises(SystemExit) as exc:
        pip_audit._cli.audit()
    assert exc.value.code == 1


def test_cli_audit_time_without_policy_is_rejected(monkeypatch):
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        pretend.raiser(AssertionError("auditor must not be constructed")),
    )
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(
        pip_audit._cli,
        "_parse_args",
        lambda *a: parser.parse_args(["--audit-time", AUDIT_TIME, "--progress-spinner", "off"]),
    )
    with pytest.raises(SystemExit) as exc:
        pip_audit._cli.audit()
    assert exc.value.code == 1


def test_cli_unparsable_audit_time_is_rejected(monkeypatch, tmp_path):
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(_policy_document([_entry()])))
    monkeypatch.setattr(
        pip_audit._cli,
        "Auditor",
        pretend.raiser(AssertionError("auditor must not be constructed")),
    )
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(
        pip_audit._cli,
        "_parse_args",
        lambda *a: parser.parse_args(
            [
                "--audit-policy",
                str(policy_path),
                "--audit-time",
                "not-a-time",
                "--progress-spinner",
                "off",
            ]
        ),
    )
    with pytest.raises(SystemExit) as exc:
        pip_audit._cli.audit()
    assert exc.value.code == 1


def test_audit_options_policy_default_is_none():
    from pip_audit._audit import AuditOptions

    assert AuditOptions().policy is None
