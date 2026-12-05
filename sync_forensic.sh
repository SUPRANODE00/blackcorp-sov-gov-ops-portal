#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

REPO_DIR="$HOME/blackcorp-sov-gov-ops-portal"
STAGING_DIR="$REPO_DIR/evidence_staging"
JSON_MANIFEST="$REPO_DIR/forensic_manifest.json"
MD_MANIFEST="$REPO_DIR/forensic_manifest.md"

cd "$REPO_DIR"
mkdir -p "$STAGING_DIR"

# 1. Verify existing manifest hashes before updating manifests
if [ -f "$JSON_MANIFEST" ]; then
  sha256sum -c <(python3 -c '
import json
m = json.load(open("forensic_manifest.json"))
rows = m.get("artifacts") or m.get("files") or []
for row in rows:
    h = row.get("sha256") or row.get("hash")
    p = row.get("path") or row.get("file") or row.get("artifact")
    if h and p:
        print(f"{h}  {p}")
')
fi

# 2. Hash all files in evidence_staging/ and generate JSON + Markdown manifests
python3 - <<'PY'
import datetime
import hashlib
import json
import os
import subprocess
from pathlib import Path

repo_dir = Path.home() / "blackcorp-sov-gov-ops-portal"
staging_dir = repo_dir / "evidence_staging"
json_path = repo_dir / "forensic_manifest.json"
md_path = repo_dir / "forensic_manifest.md"

generated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
author_name = subprocess.check_output(["git", "config", "user.name"], text=True).strip()
author_email = subprocess.check_output(["git", "config", "user.email"], text=True).strip()

files = sorted(
    [p for p in staging_dir.rglob("*") if p.is_file()],
    key=lambda p: p.relative_to(repo_dir).as_posix()
)

artifacts = []
for fpath in files:
    h = hashlib.sha256()
    size = 0
    with fpath.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    rel_path = fpath.relative_to(repo_dir).as_posix()
    mtime_utc = datetime.datetime.fromtimestamp(
        fpath.stat().st_mtime, tz=datetime.timezone.utc
    ).isoformat()
    artifacts.append({
        "path": rel_path,
        "sha256": h.hexdigest(),
        "bytes": size,
        "modified_utc": mtime_utc,
    })

manifest = {
    "repository": "SUPRANODE00/blackcorp-sov-gov-ops-portal",
    "generated_utc": generated_at,
    "operator": f"{author_name} <{author_email}>",
    "artifact_count": len(artifacts),
    "artifacts": artifacts,
}

tmp_json = json_path.with_suffix(".json.tmp")
tmp_json.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
os.replace(tmp_json, json_path)

md_lines = [
    "# Forensic Evidence Manifest",
    "",
    f"- **Repository:** `SUPRANODE00/blackcorp-sov-gov-ops-portal`",
    f"- **Generated (UTC):** `{generated_at}`",
    f"- **Operator:** `{author_name} <{author_email}>`",
    f"- **Artifact Count:** `{len(artifacts)}`",
    "",
    "| Path | SHA-256 | Bytes | Modified (UTC) |",
    "| --- | --- | ---: | --- |",
]
for item in artifacts:
    md_lines.append(
        f"| `{item['path']}` | `{item['sha256']}` | {item['bytes']} | `{item['modified_utc']}` |"
    )

tmp_md = md_path.with_suffix(".md.tmp")
tmp_md.write_text("\n".join(md_lines) + "\n", encoding="utf-8")
os.replace(tmp_md, md_path)
PY

# 3. Stage, commit if changed, and push over SSH
git add -A
if git diff --cached --quiet; then
  echo "No repository changes after manifest generation."
  git push origin main
  exit 0
fi

MSG="${1:-Forensic Manifest Update: Hashed evidence_staging and refreshed manifests}"
git commit -m "$MSG"
git push origin main
