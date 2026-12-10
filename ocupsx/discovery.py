from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .path_helpers_root_aware import Ctx
from .secret_masking import FILE_KINDS, Site, classify_file

_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "tmp", "node_modules", ".git", "__pycache__", "snap",
                        "lost+found", "var/cache", "usr/share/doc", "usr/share/man", "usr/lib/python3"}


_SEARCH_DIRS: Tuple[str, ...] = ("etc", "usr/local/etc", "opt", "srv", "home", "root", "private/etc",
                                 "var/snap/cups", "Library/Preferences")


def discover(root: Path, limit: Optional[int] = None) -> Dict[str, Dict[str, Path]]:
    """Return directory → {kind: path} for every directory holding CUPS files."""
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 8))
    found: Dict[str, Dict[str, Path]] = {}
    count = 0
    bases = [root / d for d in _SEARCH_DIRS if (root / d).is_dir()] or [root]
    for base in bases:
        base_depth = len(base.parts)
        for dp, dn, fn in os.walk(base, followlinks=False):
            rel = os.path.relpath(dp, root)
            dn[:] = [d for d in dn if d not in _SKIP_DIRS and (rel + "/" + d).lstrip("./") not in _SKIP_DIRS]
            if len(Path(dp).parts) - base_depth >= max_depth:
                dn[:] = []
            hits = {FILE_KINDS[f.lower()]: Path(dp) / f for f in fn if f.lower() in FILE_KINDS}
            if "lpoptions" in hits and len(hits) == 1 and "cups" not in dp.lower():
                continue
            if hits:
                found.setdefault(dp, {}).update(hits)
                count += len(hits)
                if count >= limit:
                    return found
    return found


def site_from_paths(paths: List[Path], ctx: Ctx) -> List[Site]:
    """Group explicit files / directories into Sites."""
    groups: Dict[str, Dict[str, Path]] = {}
    for p in paths:
        if p.is_dir():
            files = {}
            for f in sorted(p.iterdir()):
                if f.is_file() and f.name.lower() in FILE_KINDS:
                    files[FILE_KINDS[f.name.lower()]] = f
            if files:
                groups.setdefault(str(p.resolve()), {}).update(files)
            continue
        kind = classify_file(p)
        if kind is None:
            kind = "cupsd"
        g = groups.setdefault(str(p.resolve().parent), {})
        if kind in g and g[kind] != p:
            groups.setdefault(str(p.resolve()), {})[kind] = p
        else:
            g[kind] = p
    sites = []
    for d, files in groups.items():
        disp = ctx.display(Path(d)) + "/" if len(files) > 1 else ctx.display(next(iter(files.values())))
        sites.append(Site(files, ctx, disp))
    return sites
