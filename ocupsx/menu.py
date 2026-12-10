from __future__ import annotations

import csv
import io
import json
import sys
import time
from pathlib import Path
from typing import Optional

from . import ansi_colour_system as ui
from . import __website__
from .ansi_colour_system import C, clear, color, pause, terminal_width
from .interactive_modules import module_about, module_audit_path, module_audit_root, module_category_view, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .rendering import _md_esc
from .rule_catalogue import RULES
from .ui_primitives import banner, err, warn

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit CUPS Directory",  "/etc/cups or any file (auto-classified)"),
    ("2",  C.GREEN,   "Audit Offline Root",    "discover & audit a mounted tree"),
    ("3",  C.GREEN,   "Scan This Host",        "find CUPS configs locally (read-only)"),
    ("4",  C.CYAN,    "Category View",         "re-show last findings by category"),
    ("T",  C.MAGENTA, "Hardened Templates",    "secure CUPS baselines"),
    ("R",  C.MAGENTA, "Rule Catalogue",        "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",          "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",        "weak vs hardened sets"),
    ("S",  C.YELLOW,  "Settings",              "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                 "version & scoring model"),
    ("X",  C.RED,     "Exit",                  ""),
]


_DISPATCH = {
    "1": module_audit_path,
    "2": module_audit_root,
    "3": module_scan_local,
    "4": module_category_view,
    "T": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}


def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if ui._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)


def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0


def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(14) +
                 r["category"].ljust(13) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)
