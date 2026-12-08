#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_DIR"

python3 - <<'PY'
import datetime
import hashlib
import json
from pathlib import Path

repo_dir = Path(".")
staging_dir = repo_dir / "evidence_staging"
artifacts = {}
if staging_dir.exists():
    for p in sorted(staging_dir.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(staging_dir))
            artifacts[rel] = hashlib.sha256(p.read_bytes()).hexdigest()

now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
(repo_dir / "forensic_manifest.json").write_text(
    json.dumps(
        {
            "generated_at_utc": now_utc,
            "repository": str(repo_dir.resolve()),
            "artifacts": artifacts,
        },
        indent=2,
    )
    + "\n",
    encoding="utf-8",
)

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
(repo_dir / "forensic_manifest.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")
PY

./verify_forensic.py --report-json

git add .
if git diff --cached --quiet; then
  echo "No staged changes to commit."
else
  COMMIT_MSG="${1:-Forensics: Sync manifests, verification report, and repository state}"
  git commit -m "$COMMIT_MSG"
fi

git push -u origin main
git status -sb
