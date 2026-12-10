from __future__ import annotations

from .ansi_colour_system import set_no_color

import argparse
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__, __website__
from .audit_orchestration_scoring import audit_site, audit_targets, compute_score, filter_min, worst_severity
from .configuration import CONFIG
from .demo_self_test import explain_rule, run_demo
from .discovery import discover
from .finding_model import COMPONENTS, SEVERITIES, sev_at_least
from .hardened_templates import HARDENED_TEMPLATES, template_text
from .menu import _emit, _list_rules_text
from .path_helpers_root_aware import Ctx
from .rendering import EXPORTERS, render_result
from .secret_masking import Site

_EPILOG = """examples:
  OCupsX /etc/cups                                      audit a CUPS ServerRoot (all files together)
  OCupsX --cupsd /etc/cups/cupsd.conf --files /etc/cups/cups-files.conf
  OCupsX --browsed /etc/cups/cups-browsed.conf          check CVE-2024-47176 exposure
  OCupsX --root /mnt/image                              discover & audit an offline tree
  OCupsX --scan                                         discover CUPS configs on this host
  OCupsX /etc/cups --sarif -o ocupsx.sarif --min-severity medium --fail-on high
  OCupsX --list-rules --format md
  OCupsX --explain OCP-011
  OCupsX --template cupsd > cupsd.conf.hardened
  OCupsX --demo                                         self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""


def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and
                        not Path(c).expanduser().exists()) else Path(c).expanduser()
    return p if (p.is_file() or p.is_dir()) else None


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OCupsX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OCupsX — offline CUPS printing-service configuration auditor")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="CUPS ServerRoot directory or individual config files")
    for opt, kind in (("--cupsd", "cupsd"), ("--files", "files"), ("--printers", "printers"),
                      ("--client", "client"), ("--browsed", "browsed"), ("--classes", "classes"),
                      ("--snmp", "snmp")):
        parser.add_argument(opt, metavar="FILE", action="append", dest="k_" + kind,
                            help=COMPONENTS[kind] + " file (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file / directory permission checks")
    parser.add_argument("--no-logs", action="store_true", help="skip on-disk log file checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OCP-011)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OCupsX {__version__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_logs:
        CONFIG["check_logs"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)

    if args.root and not Path(args.root).expanduser().is_dir():
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    targets: List[Path] = []
    for c in args.paths:
        p = _resolve_input(ctx, c)
        if p is None:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        targets.append(p)
    sites: List[Site] = []
    explicit: Dict[str, Path] = {}
    for kind in COMPONENTS:
        for c in getattr(args, "k_" + kind, None) or []:
            p = _resolve_input(ctx, c)
            if p is None or not p.is_file():
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            explicit[kind] = p
    if explicit:
        disp = " + ".join(ctx.display(p) for p in explicit.values())
        sites.append(Site(explicit, ctx, disp[:120]))
    found: Dict[str, Dict[str, Path]] = {}
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        if not found:
            print(f"[!] no CUPS configs discovered under {base}", file=sys.stderr)
    if not targets and not sites and not found:
        if args.root or args.scan:
            return 0
        parser.print_help()
        return 0

    result = audit_targets(targets, ctx, found)
    if sites:
        extra = [audit_site(s.load()) for s in sites]
        result["reports"] = extra + result["reports"]
        result["overall"] = compute_score([f for r in result["reports"] for f in r["findings"]])
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
