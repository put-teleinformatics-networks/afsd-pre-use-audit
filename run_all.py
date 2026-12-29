"""Reproduce the published audit and compare every result with the archived values."""
import argparse
import hashlib
import importlib.metadata
import json
import math
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
INPUTS = {
    "AirForce_Dataset.csv": (129205018, "17A0102AB9D26851C8ED54225ED562668412E50DE8835F2CA6AAECFFB544996C"),
    "AirForceTrain.csv": (9935900, "885592E4A54BB037C86281FFD02114377E3CD027A69F4787AA3595333470F012"),
    "AirForceTest.csv": (9897489, "6E9FFC92D918416336CACF0900CAD223E5B08593C974DAB36603887FA885AE65"),
}
SCRIPTS = {
    "afsd_audit_v2.py": "afsd_v2.json",
    "afsd_audit_v3.py": "afsd_v3.json",
    "afsd_rf_seeds.py": "afsd_rf_seeds.json",
}
ENVIRONMENTS = {
    "reported": {"Python": "3.14.3", "pandas": "3.0.6", "numpy": "2.5.3", "scikit-learn": "1.9.1"},
    "verified": {"Python": "3.12.16", "pandas": "2.2.3", "numpy": "2.3.5", "scikit-learn": "1.8.0"},
}

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest().upper()

def compare(expected, actual, path="$"):
    """Fail on missing/extra keys, different values or non-finite numbers."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        if expected.keys() != actual.keys():
            yield f"{path}: different keys"
        for k in expected.keys() & actual.keys():
            yield from compare(expected[k], actual[k], f"{path}.{k}")
    elif isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            yield f"{path}: different lengths"
        for i, (a, b) in enumerate(zip(expected, actual)):
            yield from compare(a, b, f"{path}[{i}]")
    elif isinstance(expected, bool) or isinstance(actual, bool):
        if type(expected) != type(actual) or expected != actual:
            yield f"{path}: {expected!r} != {actual!r}"
    elif isinstance(expected, int) and isinstance(actual, int):
        if expected != actual:
            yield f"{path}: {expected} != {actual}"
    elif isinstance(expected, (float, int)) and isinstance(actual, (float, int)):
        if not (math.isfinite(expected) and math.isfinite(actual) and
                math.isclose(expected, actual, rel_tol=0.0, abs_tol=1e-10)):
            yield f"{path}: {expected} != {actual}"
    elif type(expected) != type(actual) or expected != actual:
        yield f"{path}: {expected!r} != {actual!r}"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("afsd_results_v1.0"))
    parser.add_argument("--environment", choices=ENVIRONMENTS, default="reported",
                        help="Exact reported or independently verified core software versions")
    args = parser.parse_args()
    data, out = args.data_dir.resolve(), args.output_dir.resolve()
    if out.exists():
        raise SystemExit("FAIL: output directory already exists; choose a fresh directory.")
    for name, (size, sha) in INPUTS.items():
        p = data / name
        if not p.is_file() or p.stat().st_size != size or digest(p) != sha:
            raise SystemExit(f"FAIL: missing or different input: {name}")
        print(f"PASS: input {name}", flush=True)
    versions = {"Python": ".".join(map(str, sys.version_info[:3]))}
    expected_versions = ENVIRONMENTS[args.environment]
    for name in expected_versions.keys() - {"Python"}:
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            raise SystemExit(f"FAIL: missing dependency {name}")
    if versions != expected_versions:
        raise SystemExit(f"FAIL: environment differs: {versions}; expected {expected_versions}")
    print(f"PASS: {args.environment} environment profile", flush=True)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="afsd-inputs-") as work:
        work = Path(work)
        for name in INPUTS:
            try:
                os.link(data / name, work / name)
            except OSError:
                shutil.copyfile(data / name, work / name)
        out.mkdir()
        errors = []
        per_result = {}
        for script, result in SCRIPTS.items():
            print(f"Running {script} ...", flush=True)
            subprocess.run([sys.executable, str(ROOT / script)], cwd=work, check=True)
            shutil.copyfile(work / result, out / result)
            expected = json.loads((ROOT / "results" / result).read_text(encoding="utf-8"))
            actual = json.loads((out / result).read_text(encoding="utf-8"))
            diff = list(compare(expected, actual))
            errors += [f"{result}: {d}" for d in diff]
            per_result[result] = {"status": "FAIL" if diff else "PASS", "difference_count": len(diff)}
            print(("FAIL" if diff else "PASS") + f": {result} ({len(diff)} differences)", flush=True)
        status = {"status": "FAIL" if errors else "PASS", "environment_profile": args.environment,
                  "environment": versions, "platform": platform.platform(),
                  "reported_environment_reproduced": args.environment == "reported" and not errors,
                  "per_result": per_result,
                  "input_sha256": {name: sha for name, (_, sha) in INPUTS.items()},
                  "differences": errors}
        (out / "validation.json").write_text(json.dumps(status, indent=2)+"\n", encoding="utf-8")
        for err in errors[:40]:
            print(err)
        print("FAIL: regression differs." if errors else f"PASS: all three archived results reproduced ({args.environment} environment).")
        return int(bool(errors))

if __name__ == "__main__":
    sys.exit(main())
