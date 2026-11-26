from __future__ import annotations

import json
from pathlib import Path

import pytest
from packaging.version import Version

from pip_audit._plan.catalog import (
    CATALOG_SCHEMA_VERSION,
    CatalogError,
    LocalCatalogService,
    QueryStatus,
    VersionCatalog,
    load_catalog,
)
from pip_audit._service.interface import ResolvedDependency, SkippedDependency

ASSETS = Path(__file__).parent.parent / "assets" / "plan"


def test_load_basic_catalog():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    assert catalog.schema_version == CATALOG_SCHEMA_VERSION
    assert catalog.generated_at == "2026-11-26T00:00:00Z"

    alpha = catalog.get_package("Alpha")  # uncanonicalized lookup
    assert alpha is not None
    assert alpha.name == "alpha"
    entry = catalog.get_version("alpha", Version("1.0.0"))
    assert entry is not None
    assert entry.is_queried
    assert len(entry.vulnerabilities) == 1
    assert entry.vulnerabilities[0].id == "VULN-A1"
    assert entry.vulnerabilities[0].aliases == frozenset({"CVE-A-1", "GHSA-aaaa-1111-aaaa"})


def test_queried_empty_vulns_means_clean():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    entry = catalog.get_version("alpha", Version("1.1.0"))
    assert entry.is_queried
    assert entry.vulnerabilities == ()
    # Queried + no records => no unignored vulnerability.
    assert not entry.has_unignored_vulnerability(set())


def test_unknown_distinguished_from_queried_clean():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    entry = catalog.get_version("alpha", Version("1.2.0"))
    assert entry.query_status is QueryStatus.Unknown
    assert not entry.is_queried
    # It carries no vulnerability records but must not be treated as clean.
    assert entry.vulnerabilities == ()


def test_requires_dist_parsing_and_canonicalization():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    entry = catalog.get_version("alpha", Version("1.0.0"))
    (req,) = entry.requires_dist
    assert req.name == "beta"
    assert req.specifier.contains(Version("2.0.1"), prereleases=True)
    assert not req.specifier.contains(Version("1.9"), prereleases=True)
    assert req.marker is not None


def test_ignore_matches_id_and_aliases():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    entry = catalog.get_version("alpha", Version("1.0.0"))
    assert entry.has_unignored_vulnerability(set())
    # Direct ID ignore.
    assert not entry.has_unignored_vulnerability({"VULN-A1"})
    # Alias ignore has the same effect.
    assert not entry.has_unignored_vulnerability({"CVE-A-1"})
    assert not entry.has_unignored_vulnerability({"GHSA-aaaa-1111-aaaa"})
    # Unrelated ignore does not match.
    assert entry.has_unignored_vulnerability({"VULN-OTHER"})


def test_missing_file_raises_catalog_error(tmp_path):
    with pytest.raises(CatalogError, match="could not read"):
        load_catalog(tmp_path / "nope.json")


def test_invalid_json_raises_catalog_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json")
    with pytest.raises(CatalogError, match="not valid JSON"):
        load_catalog(path)


@pytest.mark.parametrize(
    "document, message",
    [
        ({"schema_version": 99, "packages": {}}, "unsupported catalog schema_version"),
        ({"packages": []}, "must contain a 'packages' object"),
        (
            {"packages": {"foo": {}}},
            "must contain a non-empty 'versions' object",
        ),
        (
            {"packages": {"foo": {"versions": {"not-a-version": {"query_status": "queried"}}}}},
            "invalid version",
        ),
        (
            {"packages": {"foo": {"versions": {"1.0": {"query_status": "bogus"}}}}},
            "invalid query_status",
        ),
        (
            {
                "packages": {
                    "foo": {
                        "versions": {
                            "1.0": {
                                "query_status": "queried",
                                "requires_dist": ["!!not valid!!"],
                            }
                        }
                    }
                }
            },
            "invalid requires_dist entry",
        ),
        (
            {
                "packages": {
                    "foo": ["not-an-object"],
                }
            },
            "entry must be an object",
        ),
        (
            {
                "packages": {
                    "foo": {
                        "versions": {
                            "1.0": {"query_status": "unknown", "vulnerabilities": [{"id": "X"}]}
                        }
                    }
                }
            },
            "query_status 'unknown' versions must not carry",
        ),
    ],
)
def test_malformed_catalogs_raise(tmp_path, document, message):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(document))
    with pytest.raises(CatalogError, match=message):
        VersionCatalog.from_dict(document)
    with pytest.raises(CatalogError, match=message):
        load_catalog(path)


def test_canonical_name_collision_rejected(tmp_path):
    document = {
        "packages": {
            "foo.bar": {"versions": {"1.0": {"query_status": "queried"}}},
            "foo-bar": {"versions": {"1.0": {"query_status": "queried"}}},
        }
    }
    with pytest.raises(CatalogError, match="collide after canonicalization"):
        VersionCatalog.from_dict(document)


def test_duplicate_version_rejected(tmp_path):
    document = {
        "schema_version": 1,
        "packages": {
            "foo": {
                "versions": {
                    "1.0": {"query_status": "queried", "requires_dist": []},
                }
            }
        },
    }
    # Construct a collision manually through two distinct string spellings
    # that parse to the same Version.
    document["packages"]["foo"]["versions"]["1.0.0"] = {
        "query_status": "queried",
        "requires_dist": [],
    }
    with pytest.raises(CatalogError, match="duplicate version"):
        VersionCatalog.from_dict(document)


def test_local_catalog_service_queried_results():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    service = LocalCatalogService(catalog)

    dep, vulns = service.query(ResolvedDependency("alpha", Version("1.0.0")))
    assert dep == ResolvedDependency("alpha", Version("1.0.0"))
    assert {v.id for v in vulns} == {"VULN-A1"}
    assert vulns[0].aliases == {"CVE-A-1", "GHSA-aaaa-1111-aaaa"}

    _, clean = service.query(ResolvedDependency("alpha", Version("1.1.0")))
    assert clean == []

    # Unknown versions return no vulnerability results (the planner handles
    # their "uncertified" state separately).
    _, unknown = service.query(ResolvedDependency("alpha", Version("1.2.0")))
    assert unknown == []


def test_local_catalog_service_missing_version_is_skipped():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    service = LocalCatalogService(catalog)
    dep, vulns = service.query(ResolvedDependency("ghost", Version("9.9.9")))
    assert isinstance(dep, SkippedDependency)
    assert dep.is_skipped()
    assert "local version catalog" in dep.skip_reason
    assert vulns == []


def test_local_catalog_service_skips_passthrough():
    catalog = load_catalog(ASSETS / "catalog.basic.json")
    service = LocalCatalogService(catalog)
    skipped = SkippedDependency(name="x", skip_reason="already skipped")
    dep, vulns = service.query(skipped)
    assert dep is skipped
    assert vulns == []
