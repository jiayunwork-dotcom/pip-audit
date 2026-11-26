# Offline joint fix planning — reproducible demo

This directory contains a fully offline, network-free demonstration of the
joint fix planner added to `pip-audit`.

## Files

| file | role |
|------|------|
| `requirements.txt` | the pinned input manifest (`alpha==1.0.0`, `beta==2.0.0`) |
| `catalog.json` | local JSON version catalog; contains one `query_status: "unknown"` release on purpose |
| `catalog-complete.json` | the same catalog with every candidate fully queried |
| `marker-env.json` | the explicit PEP 508 marker environment (no platform values are inferred) |
| `demo_offline.py` | library-side demo: offline `Auditor` run + joint planning + fix objects |
| `run_offline_check.py` | runs the demo with socket connections forcibly disabled |

## One-time setup (network allowed here)

The project's dependencies are installed once with pip; after that nothing
in the demo contacts the network:

```bash
python -m pip install -e .[test]
```

## Reproducing the demo (fully offline)

From the repository root, with an interpreter whose dependencies are already
installed:

```bash
cd examples/joint_planning

# 1. Library workflow in isolated mode (-I): no site customization, no cwd
#    shadowing, local files only.
python -I demo_offline.py

# 2. Same workflow with every socket connection patched to raise. If this
#    completes, the audit and planning provably used no network.
python -I run_offline_check.py
```

The first catalog run is reported as **inconclusive**: a safe combination
exists, but the unqueried `alpha 1.2.0` might later change the answer. The
same search over `catalog-complete.json` is reported as **optimal**.

### CLI workflow (also offline)

The `--plan-catalog` flag replaces the online vulnerability service with the
local catalog, so `pip-audit` never reaches the network. `--no-deps
--disable-pip` keeps dependency collection local as well:

```bash
# Proven optimum, JSON report includes a "plan" block.
pip-audit -r requirements.txt --no-deps --disable-pip \
  --plan-catalog catalog-complete.json \
  --plan-marker-env python_version=3.11 \
  --format json -o report.json

# Budget-capped search: status becomes "inconclusive" when the cap binds.
pip-audit -r requirements.txt --no-deps --disable-pip \
  --plan-catalog catalog-complete.json \
  --plan-marker-env python_version=3.11 \
  --plan-expansion-budget 1 \
  --format json -o report.json

# Apply a proven-optimal plan to the requirements file.
cp requirements.txt requirements.working
pip-audit -r requirements.working --no-deps --disable-pip \
  --plan-catalog catalog-complete.json \
  --plan-marker-env python_version=3.11 \
  --fix
```

## Re-running the tests

All planner, catalog, formatter and CLI-wiring tests are offline:

```bash
python -m pytest test/plan/ -v
python -m pytest test/ --skip-online   # whole suite; marks online tests
```

## Catalog schema recap

See `docs/joint-planning/README.md` for the full design. The essential
distinction is per-version `query_status`:

* `"queried"` with an empty `vulnerabilities` list means *checked and clean*;
* `"unknown"` means *no lookup data* — such releases never enter a safe
  combination and force an inconclusive answer whenever they could matter.
