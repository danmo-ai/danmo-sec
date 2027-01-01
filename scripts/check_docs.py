#!/usr/bin/env python3
"""Validate local Markdown links without requiring third-party packages."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"\[[^]]*\]\(([^)]+)\)")


def main() -> int:
    missing = []
    for document in ROOT.rglob("*.md"):
        if any(part in {".git", "target", "node_modules", "dist"} for part in document.parts):
            continue
        for target in LINK.findall(document.read_text(encoding="utf-8")):
            if "://" in target or target.startswith(("#", "mailto:")):
                continue
            relative = target.split("#", 1)[0]
            if relative and not (document.parent / relative).resolve().exists():
                missing.append(f"{document.relative_to(ROOT)}: {target}")
    if missing:
        print("Broken Markdown links:", file=sys.stderr)
        print("\n".join(missing), file=sys.stderr)
        return 1
    print("All relative Markdown links resolve.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
