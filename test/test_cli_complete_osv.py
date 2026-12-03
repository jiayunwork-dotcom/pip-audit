import json

import pytest
from packaging.version import Version

import pip_audit._cli
from pip_audit._service.osv import OsvQueryResult, OsvService


def _r(ids=(), *, complete=True):
    from pip_audit._service import VulnerabilityResult

    vulns = [
        VulnerabilityResult(id=vuln_id, description="fake", fix_versions=[], aliases=set())
        for vuln_id in ids
    ]
    return OsvQueryResult(vulns=vulns, complete=complete)


class ScriptedOsvService(OsvService):
    """An OsvService with scripted answers and recorded requests; no network."""

    def __init__(self, responses):
        self.timeout = None
        self.osv_url = OsvService.DEFAULT_OSV_URL
        self.session = None
        self._responses = responses
        self.calls = []

    def query_complete(self, spec):
        key = (spec.canonical_name, str(spec.version))
        self.calls.append(key)
        return self._responses[key]


def _run_cli(monkeypatch, args, capsys):
    capsys.readouterr()
    parser = pip_audit._cli._parser()
    monkeypatch.setattr(pip_audit._cli, "_parse_args", lambda *a: parser.parse_args(args))
    try:
        pip_audit._cli.audit()
    except SystemExit as e:
        code = e.code
    else:
        code = 0
    return code, capsys.readouterr()


def _base_args(req_paths, *extra):
    req_args: list[str] = []
    for path in req_paths:
        req_args.extend(["-r", str(path)])
    return [
        "--progress-spinner",
        "off",
        *req_args,
        "--disable-pip",
        "-s",
        "osv",
        "--no-deps",
        "-f",
        "json",
        "--require-complete-osv",
        *extra,
    ]


@pytest.mark.parametrize(
    "bad_args",
    [
        # --require-complete-osv without each required companion flag.
        ["-r", "REQ", "-s", "osv", "--no-deps", "-f", "json", "--require-complete-osv"],
        ["-r", "REQ", "--disable-pip", "--no-deps", "-f", "json", "--require-complete-osv"],
        ["-r", "REQ", "--disable-pip", "-s", "osv", "-f", "json", "--require-complete-osv"],
        ["-r", "REQ", "--disable-pip", "-s", "osv", "--no-deps", "--require-complete-osv"],
        [
            "-r",
            "REQ",
            "--disable-pip",
            "-s",
            "pypi",
            "--no-deps",
            "-f",
            "json",
            "--require-complete-osv",
        ],
        [
            "-r",
            "REQ",
            "--disable-pip",
            "-s",
            "osv",
            "--no-deps",
            "-f",
            "columns",
            "--require-complete-osv",
        ],
        # --osv-jobs outside the mode is rejected too.
        ["-r", "REQ", "--disable-pip", "-s", "osv", "--no-deps", "-f", "json", "--osv-jobs", "2"],
        # No requirements file at all.
        ["--disable-pip", "-s", "osv", "--no-deps", "-f", "json", "--require-complete-osv"],
    ],
)
def test_complete_osv_usage_errors_exit_2_before_querying(monkeypatch, tmp_path, capsys, bad_args):
    def boom(self, spec):  # pragma: no cover - must never be reached
        raise AssertionError("OSV was queried before validation finished")

    monkeypatch.setattr(OsvService, "query_complete", boom)

    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\n")
    args = [a.replace("REQ", str(req)) for a in bad_args]
    code, _ = _run_cli(monkeypatch, ["--progress-spinner", "off", *args], capsys)
    assert code == 2


@pytest.mark.parametrize("bad_n", ["0", "-1", "abc", "1.5"])
def test_complete_osv_bad_jobs_exit_2(monkeypatch, tmp_path, capsys, bad_n):
    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\n")
    args = _base_args([req], "--osv-jobs", bad_n)
    code, _ = _run_cli(monkeypatch, args, capsys)
    assert code == 2


def _patch_service(monkeypatch, responses):
    scripted = ScriptedOsvService(responses)

    def factory(**kwargs):
        return scripted

    # The CLI reads `OsvService.DEFAULT_OSV_URL` when building the parser's
    # default before constructing the service.
    factory.DEFAULT_OSV_URL = OsvService.DEFAULT_OSV_URL
    monkeypatch.setattr(pip_audit._cli, "OsvService", factory)
    return scripted


def test_complete_osv_clean_run_exit_0(monkeypatch, tmp_path, capsys):
    req = tmp_path / "req.txt"
    req.write_text("Foo==1.0.0\nbar==2.0.0\n")
    scripted = _patch_service(
        monkeypatch,
        {
            ("foo", "1.0.0"): _r(),
            ("bar", "2.0.0"): _r(),
        },
    )

    code, captured = _run_cli(monkeypatch, _base_args([req]), capsys)

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["dependencies"] == [
        {"name": "foo", "version": "1.0.0", "vulns": []},
        {"name": "bar", "version": "2.0.0", "vulns": []},
    ]
    assert payload["fixes"] == []
    assert payload["checks"] == [
        {"name": "foo", "version": "1.0.0", "status": "complete"},
        {"name": "bar", "version": "2.0.0", "status": "complete"},
    ]
    assert sorted(scripted.calls) == [("bar", "2.0.0"), ("foo", "1.0.0")]


def test_complete_osv_vulnerable_run_exit_1(monkeypatch, tmp_path, capsys):
    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\n")
    _patch_service(monkeypatch, {("foo", "1.0.0"): _r(("PYSEC-1",))})

    code, captured = _run_cli(monkeypatch, _base_args([req]), capsys)

    assert code == 1
    payload = json.loads(captured.out)
    assert payload["dependencies"][0]["vulns"][0]["id"] == "PYSEC-1"
    assert payload["fixes"] == []
    assert payload["checks"][0]["status"] == "complete"


def test_complete_osv_incomplete_exit_2_keeps_vulns_and_bytes(monkeypatch, tmp_path, capsys):
    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\nbar==2.0.0\n")
    original_bytes = req.read_bytes()
    _patch_service(
        monkeypatch,
        {
            ("foo", "1.0.0"): _r(("PYSEC-READABLE",), complete=False),
            ("bar", "2.0.0"): _r(),
        },
    )

    code, captured = _run_cli(monkeypatch, _base_args([req], "--fix"), capsys)

    assert code == 2
    # No writeback, even with --fix: the requirements file keeps its bytes.
    assert req.read_bytes() == original_bytes
    payload = json.loads(captured.out)
    assert payload["fixes"] == []
    foo = next(dep for dep in payload["dependencies"] if dep["name"] == "foo")
    assert foo["version"] == "1.0.0"
    assert [vuln["id"] for vuln in foo["vulns"]] == ["PYSEC-READABLE"]
    assert payload["checks"] == [
        {"name": "foo", "version": "1.0.0", "status": "incomplete"},
        {"name": "bar", "version": "2.0.0", "status": "complete"},
    ]


def test_complete_osv_fix_complete_run_writes_back(monkeypatch, tmp_path, capsys):
    from pip_audit._service import VulnerabilityResult

    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\n")

    vuln = VulnerabilityResult(
        id="PYSEC-1",
        description="fake",
        fix_versions=[Version("1.1.0")],
        aliases=set(),
    )
    _patch_service(
        monkeypatch,
        {
            ("foo", "1.0.0"): OsvQueryResult(vulns=[vuln], complete=True),
            ("foo", "1.1.0"): _r(),
        },
    )

    code, captured = _run_cli(monkeypatch, _base_args([req], "--fix", "--osv-jobs", "2"), capsys)

    assert code == 0
    payload = json.loads(captured.out)
    assert payload["fixes"] == [
        {"name": "foo", "old_version": "1.0.0", "new_version": "1.1.0"}
    ]
    assert payload["checks"] == [
        {"name": "foo", "version": "1.0.0", "status": "complete"},
        {"name": "foo", "version": "1.1.0", "status": "complete"},
    ]
    # The dependency record keeps the original version; the file is rewritten.
    assert payload["dependencies"][0]["version"] == "1.0.0"
    assert "foo==1.1.0" in req.read_text()


def test_complete_osv_multiple_requirement_files(monkeypatch, tmp_path, capsys):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("foo==1.0.0\n")
    second.write_text("bar==2.0.0\n")
    scripted = _patch_service(
        monkeypatch,
        {("foo", "1.0.0"): _r(), ("bar", "2.0.0"): _r(complete=False)},
    )

    code, captured = _run_cli(monkeypatch, _base_args([first, second]), capsys)

    assert code == 2
    payload = json.loads(captured.out)
    assert {dep["name"] for dep in payload["dependencies"]} == {"foo", "bar"}
    assert sorted(scripted.calls) == [("bar", "2.0.0"), ("foo", "1.0.0")]
    assert first.read_bytes() == b"foo==1.0.0\n"
    assert second.read_bytes() == b"bar==2.0.0\n"


def test_complete_osv_empty_and_withdrawn_are_complete(monkeypatch, tmp_path, capsys):
    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\nbar==2.0.0\n")
    _patch_service(
        monkeypatch,
        {
            # Both representations of "nothing found" are complete.
            ("foo", "1.0.0"): OsvQueryResult(vulns=[], complete=True),
            ("bar", "2.0.0"): OsvQueryResult(vulns=[], complete=True),
        },
    )

    code, captured = _run_cli(monkeypatch, _base_args([req]), capsys)

    assert code == 0
    payload = json.loads(captured.out)
    assert all(check["status"] == "complete" for check in payload["checks"])


def test_complete_osv_ignore_vuln_filters_without_requery(monkeypatch, tmp_path, capsys):
    from pip_audit._service import VulnerabilityResult

    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\n")
    vuln = VulnerabilityResult(
        id="PYSEC-IGNORE",
        description="fake",
        fix_versions=[],
        aliases=set(),
    )
    scripted = _patch_service(
        monkeypatch, {("foo", "1.0.0"): OsvQueryResult(vulns=[vuln], complete=True)}
    )

    code, captured = _run_cli(
        monkeypatch, _base_args([req], "--ignore-vuln", "PYSEC-IGNORE"), capsys
    )

    # Filtering the only vulnerability leaves a clean run; exactly one query
    # was made (ignoring must not trigger another round of requests).
    assert code == 0
    assert scripted.calls == [("foo", "1.0.0")]
    payload = json.loads(captured.out)
    assert payload["dependencies"][0]["vulns"] == []
    assert payload["checks"][0]["status"] == "complete"


def test_complete_osv_incomplete_with_ignore_still_exits_2(monkeypatch, tmp_path, capsys):
    from pip_audit._service import VulnerabilityResult

    req = tmp_path / "req.txt"
    req.write_text("foo==1.0.0\n")
    vuln = VulnerabilityResult(
        id="PYSEC-KEEP", description="fake", fix_versions=[], aliases=set()
    )
    _patch_service(
        monkeypatch,
        {("foo", "1.0.0"): OsvQueryResult(vulns=[vuln], complete=False)},
    )

    # Even ignoring every readable vulnerability cannot make an incomplete
    # response complete.
    code, captured = _run_cli(
        monkeypatch, _base_args([req], "--ignore-vuln", "PYSEC-KEEP"), capsys
    )

    assert code == 2
    payload = json.loads(captured.out)
    assert payload["fixes"] == []
    assert payload["checks"][0]["status"] == "incomplete"


def test_complete_osv_repeated_requirement_files(monkeypatch, tmp_path, capsys):
    first = tmp_path / "first.txt"
    second = tmp_path / "second.txt"
    first.write_text("foo==1.0.0\n")
    second.write_text("foo==1.0.0\nbar==2.0.0\n")
    scripted = _patch_service(
        monkeypatch,
        {("foo", "1.0.0"): _r(), ("bar", "2.0.0"): _r()},
    )

    code, captured = _run_cli(monkeypatch, _base_args([first, second]), capsys)

    assert code == 0
    payload = json.loads(captured.out)
    # The duplicated pinned requirement is collected once, so each
    # name/version pair is queried a single time.
    assert sorted(scripted.calls) == [("bar", "2.0.0"), ("foo", "1.0.0")]
    assert {dep["name"] for dep in payload["dependencies"]} == {"foo", "bar"}


def test_complete_osv_skipped_dependency_is_reported_not_queried(monkeypatch, tmp_path, capsys):
    # A URL requirement cannot be pinned and is therefore skipped; the
    # complete path must report it without issuing an OSV query.
    req = tmp_path / "req.txt"
    req.write_text("git+https://example.com/repo.git#egg=foo\nbar==2.0.0\n")
    scripted = _patch_service(monkeypatch, {("bar", "2.0.0"): _r()})

    code, captured = _run_cli(monkeypatch, _base_args([req]), capsys)

    assert code == 0
    payload = json.loads(captured.out)
    names = {dep["name"] for dep in payload["dependencies"]}
    assert "foo" in names and "bar" in names
    assert scripted.calls == [("bar", "2.0.0")]
    assert [check["name"] for check in payload["checks"]] == ["bar"]
