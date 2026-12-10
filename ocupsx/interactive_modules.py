from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .audit_orchestration_scoring import audit_targets, filter_min
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_self_test import explain_rule, run_demo
from .discovery import discover
from .finding_model import CATEGORIES, COMPONENTS, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES
from .path_helpers_root_aware import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p


def _run_and_show(targets: List[Path], ctx: Ctx, label: str = "",
                  discovered: Optional[Dict[str, Dict[str, Path]]] = None) -> None:
    allp = list(targets) + [p for v in (discovered or {}).values() for p in v.values()]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx, discovered), "auditing")
    _show_result(res, label)


def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)


def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])


def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "File", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OCP-011 or 5)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))


def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_audit_path() -> None:
    print_header("Audit a CUPS configuration")
    hint("A ServerRoot directory (e.g. /etc/cups) audits every file together — cross-file checks need it.")
    hint("A single file is classified by name or content (cupsd / cups-files / printers / client / browsed).")
    p = _ask_path("Path to file or directory", allow_dir=True)
    if p:
        _run_and_show([p], Ctx(None), _safe_name(str(p)))


def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering CUPS configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No CUPS configuration found under " + str(base))
        return
    for d, files in sorted(found.items()):
        ok(ctx.display(Path(d)) + "  " + color(", ".join(sorted(COMPONENTS.get(k, k) for k in files)), C.DIM))
    _run_and_show([], ctx, label, found)


def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))


def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /usr/local/etc, /opt, /srv, /var/snap/cups ... Read-only, no network.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")


def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "cupsd.conf", "2": "cups-files.conf", "3": "client.conf", "4": "cups-browsed.conf",
            "5": "printers.conf (example queue)"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "cupsd", "2": "files", "3": "client", "4": "browsed", "5": "printers"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)


def module_about() -> None:
    print_header("About OCupsX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Covers cupsd.conf, cups-files.conf, printers.conf, classes.conf, client.conf, cups-browsed.conf,")
    hint("snmp.conf and subscriptions.conf — evaluated together per ServerRoot directory.")
    hint("Device URI credentials and SNMP communities are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
