#!/usr/bin/env python3
"""RF embedded auto-tailor (SIMULATED). Inventories source, emits manifest.
No RF transmission, no carrier/network access, external_actions_enabled=false.
Per-site RF values blank for the owner to supply - never guessed."""
import json, pathlib, collections
ROOT = pathlib.Path(__file__).resolve().parents[1]
EXT = {'.py':'python','.js':'javascript','.ts':'typescript','.html':'html','.css':'css','.sh':'shell','.c':'c','.cpp':'cpp','.rs':'rust','.go':'go','.md':'docs'}
def main():
    counts=collections.Counter(); files=0
    for p in ROOT.rglob('*'):
        if '.git' in p.parts or not p.is_file(): continue
        files+=1; counts[EXT.get(p.suffix.lower(),'other')]+=1
    manifest={"data_state":"SIMULATED","external_actions_enabled":False,"human_approval_required":True,
      "rf_embedded":{"band":"","frequency_mhz":"","rsrp_dbm":"","note":"Blank = owner-supplied per site. Simulated only; no transmission."},
      "tailoring":{"files_inventoried":files,"languages":dict(sorted(counts.items()))}}
    (ROOT/'rf-tailored-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps(manifest,indent=2))
if __name__=='__main__': main()
