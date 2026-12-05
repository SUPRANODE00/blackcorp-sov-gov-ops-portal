#!/data/data/com.termux/files/usr/bin/env python3
import hashlib
import json
import re
import sys
from pathlib import Path


def sha256_and_size(file_path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    total_bytes = 0
    with file_path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
            total_bytes += len(chunk)
    return digest.hexdigest(), total_bytes


def parse_markdown_manifest(md_path: Path) -> list[dict]:
    rows = []
    if not md_path.exists():
        return rows

    row_pattern = re.compile(
        r"^\|\s*`([^`]+)`\s*\|\s*`([0-9a-fA-F]{64})`\s*\|\s*(\d+)\s*\|"
    )
    for line in md_path.read_text(encoding="utf-8").splitlines():
        match = row_pattern.match(line.strip())
        if match:
            rows.append({
                "path": match.group(1).strip(),
                "sha256": match.group(2).strip().lower(),
                "bytes": int(match.group(3)),
            })
    return rows


def main() -> int:
    repo_dir = Path.home() / "blackcorp-sov-gov-ops-portal"
    staging_dir = repo_dir / "evidence_staging"
    json_path = repo_dir / "forensic_manifest.json"
    md_path = repo_dir / "forensic_manifest.md"

    issues: list[str] = []

    if not json_path.exists():
        issues.append(f"MISSING MANIFEST: {json_path.name} does not exist.")
        json_rows = []
    else:
        try:
            manifest_data = json.loads(json_path.read_text(encoding="utf-8"))
        except Exception as exc:
            issues.append(f"INVALID JSON: {json_path.name} failed to parse ({exc}).")
            manifest_data = {}

        raw_rows = manifest_data.get("artifacts") or manifest_data.get("files") or []
        json_rows = []
        for entry in raw_rows:
            rel_path = entry.get("path") or entry.get("file") or entry.get("artifact") or ""
            expected_hash = (entry.get("sha256") or entry.get("hash") or "").strip().lower()
            expected_bytes = entry.get("bytes")
            if not rel_path or not expected_hash:
                issues.append(f"MALFORMED JSON ENTRY: {entry}")
                continue
            json_rows.append({
                "path": rel_path,
                "sha256": expected_hash,
                "bytes": expected_bytes,
            })

    md_rows = parse_markdown_manifest(md_path)
    if not md_path.exists():
        issues.append(f"MISSING MANIFEST: {md_path.name} does not exist.")
    elif not md_rows:
        issues.append(f"EMPTY OR UNPARSED MARKDOWN TABLE: no artifact rows found in {md_path.name}.")

    # Cross-check JSON and Markdown entries
    json_by_path = {r["path"]: r for r in json_rows}
    md_by_path = {r["path"]: r for r in md_rows}

    for rel_path, j_row in json_by_path.items():
        if rel_path not in md_by_path:
            issues.append(f"MANIFEST DRIFT (MD MISSING ENTRY): {rel_path} present in JSON but not MD.")
        else:
            m_row = md_by_path[rel_path]
            if j_row["sha256"] != m_row["sha256"]:
                issues.append(
                    f"MANIFEST DRIFT (HASH MISMATCH JSON vs MD): {rel_path} "
                    f"json={j_row['sha256']} md={m_row['sha256']}"
                )
            if j_row["bytes"] is not None and j_row["bytes"] != m_row["bytes"]:
                issues.append(
                    f"MANIFEST DRIFT (SIZE MISMATCH JSON vs MD): {rel_path} "
                    f"json={j_row['bytes']} md={m_row['bytes']}"
                )

    for rel_path in md_by_path:
        if rel_path not in json_by_path:
            issues.append(f"MANIFEST DRIFT (JSON MISSING ENTRY): {rel_path} present in MD but not JSON.")

    # Verify each manifested artifact against disk
    verified_count = 0
    for row in json_rows:
        rel_path = row["path"]
        target = repo_dir / rel_path
        if not target.exists() or not target.is_file():
            issues.append(f"MISSING FILE: {rel_path} referenced in manifest does not exist.")
            continue

        actual_hash, actual_bytes = sha256_and_size(target)
        if actual_hash != row["sha256"]:
            issues.append(
                f"HASH MISMATCH: {rel_path} expected={row['sha256']} actual={actual_hash}"
            )
            continue

        if row["bytes"] is not None and actual_bytes != row["bytes"]:
            issues.append(
                f"SIZE MISMATCH: {rel_path} expected={row['bytes']} actual={actual_bytes}"
            )
            continue

        verified_count += 1

    # Detect staged files missing from manifest
    disk_staged = sorted(
        [p.relative_to(repo_dir).as_posix() for p in staging_dir.rglob("*") if p.is_file()]
    ) if staging_dir.exists() else []

    unmanifested = [p for p in disk_staged if p not in json_by_path]
    for rel_path in unmanifested:
        issues.append(f"UNMANIFESTED STAGED FILE: {rel_path} is in evidence_staging/ but missing from manifest.")

    print(f"Manifest entries (JSON): {len(json_rows)}")
    print(f"Manifest entries (MD):   {len(md_rows)}")
    print(f"Staged files on disk:    {len(disk_staged)}")
    print(f"Verified artifacts:      {verified_count}")

    if issues:
        print("\nAudit Findings:")
        for item in issues:
            print(f"  - {item}")
        return 1

    print("\nStatus: PASS — JSON and Markdown manifests match all staged artifacts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
