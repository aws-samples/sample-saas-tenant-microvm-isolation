"""Run the static and dependency scans on an extracted tenant bundle.

Writes a JSON report with ``passed`` and a short ``summary``. Exits non-zero
only when a scanner could not run, so the workflow can tell "the code failed
the scan" apart from "the scan broke".

Checks:

* Bandit, high severity and high confidence findings
* Semgrep, platform rule set in ``semgrep-rules.yml`` (ERROR findings)
* Amazon Inspector: ``inspector-sbomgen`` builds a CycloneDX SBOM of the
  bundle's dependencies, ``inspector-scan scan-sbom`` reports CVEs. Critical
  findings fail the scan.
"""

import argparse
import json
import subprocess  # nosec B404 - this is the platform scanner, not tenant code
import sys
import tempfile
from pathlib import Path

import boto3


def run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)  # nosec B603


def bandit(source: str) -> dict:
    proc = run([sys.executable, "-m", "bandit", "-r", source, "-f", "json", "-q", "--severity-level", "high", "--confidence-level", "high"])
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"bandit failed: {proc.stderr[-500:]}")
    data = json.loads(proc.stdout or "{}")
    findings = [
        {"test": r["test_id"], "file": r["filename"].replace(source, "", 1), "line": r["line_number"], "issue": r["issue_text"]}
        for r in data.get("results", [])
    ]
    return {"findings": findings}


def semgrep(source: str, rules: str) -> dict:
    semgrep_bin = str(Path(sys.executable).parent / "semgrep")
    proc = run([semgrep_bin, "scan", "--config", rules, "--json", "--metrics", "off", "--disable-version-check", "--quiet", source])
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"semgrep failed: {proc.stderr[-500:]}")
    data = json.loads(proc.stdout or "{}")
    findings = [
        {"rule": r["check_id"].rsplit(".", 1)[-1], "file": r["path"].replace(source, "", 1), "line": r["start"]["line"]}
        for r in data.get("results", [])
        if r.get("extra", {}).get("severity") == "ERROR"
    ]
    return {"findings": findings}


def inspector(source: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        sbom_path = Path(tmp) / "sbom.json"
        proc = run(["inspector-sbomgen", "directory", "--path", source, "-o", str(sbom_path), "--disable-progress-bar"])
        if proc.returncode != 0:
            raise RuntimeError(f"sbomgen failed: {proc.stderr[-500:]}")
        sbom = json.loads(sbom_path.read_text())
    if not sbom.get("components"):
        return {"components": 0, "findings": []}
    resp = boto3.client("inspector-scan").scan_sbom(sbom=sbom, outputFormat="CYCLONE_DX_1_5")
    result = resp.get("sbom", {})
    findings = []
    for vuln in result.get("vulnerabilities", []):
        severities = {r.get("severity", "").lower() for r in vuln.get("ratings", [])}
        if "critical" in severities:
            findings.append({"id": vuln.get("id"), "severity": "critical", "affects": [a.get("ref") for a in vuln.get("affects", [])][:5]})
    return {"components": len(sbom.get("components", [])), "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--rules", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    report = {"bandit": bandit(args.source), "semgrep": semgrep(args.source, args.rules), "inspector": inspector(args.source)}
    counts = {name: len(section["findings"]) for name, section in report.items()}
    report["passed"] = not any(counts.values())
    report["summary"] = "passed" if report["passed"] else "security scan failed: " + ", ".join(f"{k}={v}" for k, v in counts.items() if v)
    Path(args.out).write_text(json.dumps(report, indent=2))
    print(report["summary"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
