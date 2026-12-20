#!/usr/bin/env python3
"""Install one portable ADIE skill for Claude Code and/or Codex."""
import argparse, json, re, shutil, sys
from pathlib import Path
SOURCE=Path(__file__).resolve().parents[1]/"skills"/"adie"
MARKER=".adie-install.json"

def skill_version():
    m=re.search(r'^VERSION\s*=\s*"([^"]+)"',(SOURCE/"scripts"/"adie.py").read_text(encoding="utf-8"),re.MULTILINE)
    if not m: raise SystemExit("Could not read VERSION from adie.py; extract entire ZIP before installing.")
    return m.group(1)
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--agent",choices=["claude","codex","both"],default="both")
    p.add_argument("--scope",choices=["user","project"],default="user")
    p.add_argument("--project",default=".")
    p.add_argument("--uninstall",action="store_true")
    a=p.parse_args()
    base=Path.home() if a.scope=="user" else Path(a.project).expanduser().resolve()
    if not base.is_dir(): p.error("Scope directory does not exist")
    targets=[]
    for agent in ("claude","codex"):
        if a.agent not in (agent,"both"): continue
        path=base/(".claude" if agent=="claude" else ".agents")/"skills"/"adie"
        for q in [path,path.parent,path.parent.parent]:
            if q.is_symlink(): p.error("Refusing symbolic-link installation destination")
        if path.exists():
            if not (path/MARKER).is_file(): p.error("Unmanaged existing skill: "+str(path))
            if not a.uninstall: p.error("Already installed: "+str(path)+". Uninstall explicitly before reinstalling.")
        targets.append(path)
    for path in targets:
        if a.uninstall:
            if path.exists(): shutil.rmtree(path); print("Removed ADIE:",path)
            continue
        if not (SOURCE/"SKILL.md").is_file(): p.error("Extract entire ZIP before installing.")
        path.parent.mkdir(parents=True,exist_ok=True)
        shutil.copytree(SOURCE,path,ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
        (path/MARKER).write_text(json.dumps({"name":"adie","version":skill_version()}),encoding="utf-8")
        print("Installed ADIE:",path)
        print("CLI:",path/"scripts"/"adie.py")
    return 0
if __name__=="__main__": sys.exit(main())
