#!/usr/bin/env python3
import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_staged_files(staging_dir: Path) -> dict[str, str]:
    if not staging_dir.exists():
        return {}
    files: dict[str, str] = {}
    for p in sorted(staging_dir.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(staging_dir))
            files[rel] = sha256_file(p)
    return files


def load_json_manifest(json_path: Path) -> dict[str, str]:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("artifacts"), dict):
        return {str(k): str(v) for k, v in data["artifacts"].items()}
    if isinstance(data, dict) and isinstance(data.get("files"), list):
        out: dict[str, str] = {}
        for item in data["files"]:
            if isinstance(item, dict) and "path" in item and "sha256" in item:
                out[str(item["path"])] = str(item["sha256"])
        return out
    raise ValueError("Unsupported forensic_manifest.json structure")


def load_md_manifest(md_path: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for line in md_path.read_text(encoding="utf-8").splitlines():
        parts = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if len(parts) >= 2 and parts[0] and len(parts[1]) == 64:
            if all(ch in "0123456789abcdefABCDEF" for ch in parts[1]):
                hashes[parts[0]] = parts[1].lower()
    return hashes


def write_initial_manifests(repo_dir: Path, staging_dir: Path, json_path: Path, md_path: Path) -> None:
    staging_dir.mkdir(parents=True, exist_ok=True)
    seed_file = staging_dir / "baseline_node_oran_01.log"
    if not seed_file.exists():
        seed_file.write_text(
            "node_id=node-oran-01 rat_mode=O-RAN compartment_id=comp-local-primary status=active\n",
            encoding="utf-8",
        )
    artifacts = collect_staged_files(staging_dir)
    now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    payload = {
        "generated_at_utc": now_utc,
        "repository": str(repo_dir),
        "artifacts": artifacts,
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        "# Forensic Manifest",
        "",
        f"Generated (UTC): `{now_utc}`",
        "",
        "| Artifact | SHA-256 |",
        "| --- | --- |",
    ]
    for rel, digest in sorted(artifacts.items()):
        md_lines.append(f"| `{rel}` | `{digest}` |")
    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify forensic manifest against staged evidence.")
    parser.add_argument(
        "--report-json",
        nargs="?",
        const="__TIMESTAMPED__",
        default=None,
        metavar="OUTPUT_PATH",
    )
    parser.add_argument(
        "--init-if-missing",
        action="store_true",
        help="Create initial baseline evidence and manifests if none exist.",
    )
    args = parser.parse_args()

    repo_dir = Path(__file__).resolve().parent
    staging_dir = repo_dir / "evidence_staging"
    json_path = repo_dir / "forensic_manifest.json"
    md_path = repo_dir / "forensic_manifest.md"

    if args.init_if_missing and (not json_path.exists() or not md_path.exists()):
        write_initial_manifests(repo_dir, staging_dir, json_path, md_path)

    checked_at_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
    issues: list[str] = []

    if not json_path.exists():
        issues.append("Missing forensic_manifest.json")
    if not md_path.exists():
        issues.append("Missing forensic_manifest.md")

    json_map: dict[str, str] = {}
    md_map: dict[str, str] = {}
    disk_map = collect_staged_files(staging_dir)

    if json_path.exists():
        try:
            json_map = load_json_manifest(json_path)
        except Exception as exc:
            issues.append(f"Invalid forensic_manifest.json: {exc}")

    if md_path.exists():
        try:
            md_map = load_md_manifest(md_path)
        except Exception as exc:
            issues.append(f"Invalid forensic_manifest.md: {exc}")

    if json_path.exists() and md_path.exists() and json_map != md_map:
        issues.append("Mismatch between forensic_manifest.json and forensic_manifest.md entries")

    for rel, digest in json_map.items():
        if rel not in disk_map:
            issues.append(f"Manifest artifact missing on disk: {rel}")
        elif disk_map[rel] != digest.lower():
            issues.append(f"SHA-256 mismatch for {rel}")

    for rel in disk_map:
        if rel not in json_map:
            issues.append(f"Unmanifested staged artifact on disk: {rel}")

    verified_count = sum(
        1 for rel, digest in json_map.items() if rel in disk_map and disk_map[rel] == digest.lower()
    )

    print(f"Manifest entries (JSON): {len(json_map)}")
    print(f"Manifest entries (MD):   {len(md_map)}")
    print(f"Staged files on disk:    {len(disk_map)}")
    print(f"Verified artifacts:      {verified_count}")

    passed = len(issues) == 0
    if passed:
        print("Status: PASS — JSON and Markdown manifests match all staged artifacts.")
    else:
        print("Status: FAIL")
        for item in issues:
            print(f"  - {item}")

    if args.report_json is not None:
        if args.report_json == "__TIMESTAMPED__":
            safe_stamp = checked_at_utc.replace(":", "-").replace("+", "Z")
            report_path = repo_dir / "audit_reports" / f"audit_report_{safe_stamp}.json"
        else:
            cand = Path(args.report_json)
            report_path = cand if cand.is_absolute() else (repo_dir / cand)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_payload = {
            "checked_at_utc": checked_at_utc,
            "passed": passed,
            "manifest_entries_json": len(json_map),
            "manifest_entries_md": len(md_map),
            "staged_files_on_disk": len(disk_map),
            "verified_artifacts": verified_count,
            "issues": issues,
        }
        report_path.write_text(json.dumps(report_payload, indent=2) + "\n", encoding="utf-8")
        print(f"Report written: {report_path}")

    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
