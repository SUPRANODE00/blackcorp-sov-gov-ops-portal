#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

REPO_DIR="$HOME/blackcorp-sov-gov-ops-portal"
STAGING_DIR="$REPO_DIR/evidence_staging"
JSON_MANIFEST="$REPO_DIR/forensic_manifest.json"
MD_MANIFEST="$REPO_DIR/forensic_manifest.md"
VERIFIER="$REPO_DIR/verify_forensic.py"

VERIFY_ONLY=0
TAG_NAME=""
COMMIT_MSG=""

usage() {
  cat <<'USAGE'
Usage: sync_forensic.sh [--verify-only] [--tag <tag_name>] [-m|--message <msg>]

Options:
  --verify-only       Run verify_forensic.py against existing manifests and exit
                      without generating manifests, committing, tagging, or pushing.
  --tag <tag_name>    Create an annotated audit snapshot git tag on the commit
                      (or current HEAD if no new changes) and push the tag.
  -m, --message <msg> Custom commit message.
  -h, --help          Show this help text.
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --verify-only)
      VERIFY_ONLY=1
      shift
      ;;
    --tag)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "Error: --tag requires a tag name." >&2
        exit 1
      fi
      TAG_NAME="$2"
      shift 2
      ;;
    -m|--message)
      if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        echo "Error: $1 requires a commit message." >&2
        exit 1
      fi
      COMMIT_MSG="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      if [ -z "$COMMIT_MSG" ]; then
        COMMIT_MSG="$1"
        shift
      else
        echo "Error: Unexpected argument '$1'." >&2
        usage >&2
        exit 1
      fi
      ;;
  esac
done

cd "$REPO_DIR"
mkdir -p "$STAGING_DIR"

# 1. Verify existing manifests against staged files when manifests exist
if [ -f "$JSON_MANIFEST" ] || [ -f "$MD_MANIFEST" ]; then
  if [ -x "$VERIFIER" ]; then
    "$VERIFIER"
  else
    python3 "$VERIFIER"
  fi
fi

if [ "$VERIFY_ONLY" -eq 1 ]; then
  echo "Verify-only mode complete; no manifests written or Git operations run."
  exit 0
fi

# 2. Hash all files in evidence_staging/ and write JSON + Markdown manifests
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

# 3. Stage changes, commit if modified, and push branch
git add -A
MSG="${COMMIT_MSG:-Forensic Manifest Update: Hashed evidence_staging and refreshed manifests}"

if git diff --cached --quiet; then
  echo "No repository changes to commit."
  git push origin main
else
  git commit -m "$MSG"
  git push origin main
fi

# 4. Optionally create and push an audit snapshot tag
if [ -n "$TAG_NAME" ]; then
  if git rev-parse -q --verify "refs/tags/$TAG_NAME" >/dev/null; then
    echo "Error: Git tag '$TAG_NAME' already exists locally." >&2
    exit 1
  fi
  git tag -a "$TAG_NAME" -m "Audit Snapshot: $TAG_NAME"
  git push origin "$TAG_NAME"
fi
