from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import __version__
from .ansi_colour_system import C
from .discovery import site_from_paths
from .finding_model import COMPONENTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .parser import finding
from .path_helpers_root_aware import Ctx
from .secret_masking import Site
from .summary import audit_site_checks, site_summary
from .ui_primitives import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OCP-134", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))


def audit_site(s: Site) -> Dict[str, Any]:
    t0 = time.time()
    if not s.texts and not s.read_errors:
        s.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in s.read_errors:
        ff.append(finding("OCP-135", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = "CUPS"
    if s.texts:
        for _name, fn in audit_site_checks(s):
            _safe_run(ff, (lambda fn=fn: fn(s)), s.display)
        try:
            summary = site_summary(s)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OCP-134", file=s.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OCP-133", file=s.display,
                          evidence=role + ", " + str(len(s.trees)) + " file(s): " +
                          ", ".join(sorted(COMPONENTS.get(k, k) for k in s.trees))))
    ff = sort_findings(dedupe(ff))
    first = next(iter(s.files.values())) if s.files else Path(".")
    return {
        "target": s.display, "path": str(first.parent if len(s.files) > 1 else first),
        "kind": "cups", "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }


def audit_targets(paths: List[Path], ctx: Ctx, discovered: Optional[Dict[str, Dict[str, Path]]] = None
                  ) -> Dict[str, Any]:
    """paths: explicit files / directories; discovered: output of discover()."""
    sites = site_from_paths(paths, ctx) if paths else []
    known = {str(p.resolve()) for s in sites for p in s.files.values()}
    for d, files in sorted((discovered or {}).items()):
        files = {k: p for k, p in files.items() if str(p.resolve()) not in known}
        if files:
            sites.append(Site(files, ctx, ctx.display(Path(d)) + "/"))
    reports = [audit_site(s.load()) for s in sites]
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OCupsX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
