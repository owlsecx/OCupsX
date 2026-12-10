from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import textwrap
from pathlib import Path
from typing import Any, Dict, List, Optional

from .audit_orchestration_scoring import audit_targets
from .configuration import CONFIG
from .finding_model import CATEGORIES, COMPONENTS
from .hardened_templates import HARDENED_TEMPLATES
from .knowledge_base import _DEMO_SECRETS
from .path_helpers_root_aware import Ctx
from .rendering import EXPORTERS, render_result
from .rule_catalogue import RULES
from .secret_masking import mask_secret
from .ui_primitives import err, info, ok, print_header, section

_DEMO_CUPSD_WEAK = """# OCupsX demo — deliberately insecure cupsd.conf
LogLevel info
LogLevel debug2
AccessLogLevel all
MaxLogSize 0
PreserveJobFiles Yes
PreserveJobHistory Yes
MaxJobs 0
LimitRequestBody 0
MaxClients 50000
Port 631
Listen 203.0.113.10:631
ServerAlias *
HostNameLookups On
ServerTokens Full
ServerAdmin printadmin@example.com
WebInterface Yes
Browsing On
BrowseLocalProtocols dnssd
BrowseRemoteProtocols cups
DefaultShared Yes
DefaultAuthType Basic
DefaultEncryption Never
SSLOptions AllowSSL3 AllowRC4 MinTLS1.0
FileDevice Yes
SetEnv LD_PRELOAD /tmp/libhook.so
Encyrption Required
DefaultPolicy corp
<Location />
  Order deny,allow
</Location>
<Location /admin>
  Order allow,deny
  Allow all
</Location>
<Location /admin/conf>
  AuthType None
  Order allow,deny
  Allow from 0.0.0.0/0
</Location>
<Location /admin/log>
  Order allow,deny
  Allow @LOCAL
</Location>
<Location /printers>
  AuthType Basic
  Require valid-user
  Encryption Never
  Order allow,deny
  Allow 10.0.0.0/8
  Allow printhost.corp.example
  Allow all
</Location>
<Policy default>
  JobPrivateAccess all
  JobPrivateValues none
  SubscriptionPrivateAccess all
  SubscriptionPrivateValues none
  <Limit Create-Job Print-Job Print-URI Validate-Job>
    Order deny,allow
  </Limit>
  <Limit Cancel-Job Hold-Job Release-Job Restart-Job Purge-Jobs Set-Job-Attributes CUPS-Move-Job CUPS-Get-Document>
    Order deny,allow
  </Limit>
  <Limit CUPS-Add-Modify-Printer CUPS-Delete-Printer CUPS-Add-Modify-Class CUPS-Delete-Class CUPS-Set-Default>
    AuthType None
    Order deny,allow
  </Limit>
  <Limit Pause-Printer Resume-Printer Enable-Printer Disable-Printer>
    AuthType Default
    Require valid-user
    Satisfy any
    Order deny,allow
  </Limit>
  <Limit All>
    Order deny,allow
    Allow all
  </Limit>
</Policy>
</Limit>
"""


_DEMO_FILES_WEAK = """SystemGroup sys root users
User root
Group root
FileDevice Yes
RemoteRoot root
Sandboxing Relaxed
FatalErrors none
ConfigFilePerm 0666
LogFilePerm 0644
RequestRoot /tmp
TempDir @D@/tmpdir
ServerBin @D@/serverbin
ServerKeychain @D@/ssl
CreateSelfSignedCerts yes
AccessLog @D@/log/access_log
ErrorLog @D@/log/error_log
PageLog @D@/log/page_log
"""


_DEMO_PRINTERS_WEAK = """# Printer configuration file for CUPS (OCupsX demo)
<DefaultPrinter office>
  DeviceURI smb://CORP;printuser:smbPw!Corp77@fileserver/office
  Shared Yes
  OpPolicy finance
</DefaultPrinter>
<Printer remote-hp>
  DeviceURI ipp://admin:S3cretIPP-Adm1n@203.0.113.50:631/printers/hp
  Shared Yes
</Printer>
<Printer labels>
  DeviceURI file:///var/www/html/labels.prn
  Shared No
</Printer>
<Printer archiver>
  DeviceURI pipe:/usr/local/bin/archive-job
  Shared No
</Printer>
<Printer legacy>
  DeviceURI lpd://10.0.0.20/queue
  Shared No
</Printer>
<Printer web>
  DeviceURI http://198.51.100.7/print?user=ops&password=Pr1ntP@ss2026
  Shared No
</Printer>
"""


_DEMO_CLIENT_WEAK = """ServerName print.example.com
Encryption Never
ValidateCerts No
AllowAnyRoot Yes
AllowExpiredCerts Yes
TrustOnFirstUse Yes
SSLOptions AllowSSL3
User root
"""


_DEMO_BROWSED_WEAK = """# OCupsX demo — vulnerable cups-browsed.conf (CVE-2024-47176 pattern)
BrowseRemoteProtocols dnssd cups
BrowseAllow all
CreateIPPPrinterQueues All
NewIPPPrinterQueuesShared Yes
BrowsePoll printserver.example.com:631
DebugLogging file stderr
"""


_DEMO_BROWSED_DEFAULT = """# cups-browsed.conf shipped with every option commented out
# BrowseRemoteProtocols dnssd cups
# BrowseAllow 192.168.0.0/16
"""


_DEMO_SNMP_WEAK = """Address @LOCAL
Community public
"""


_DEMO_SUBS_WEAK = """# Subscription configuration file for CUPS (OCupsX demo)
NextSubscriptionId 2
<Subscription 1>
  Events job-completed
  Owner alice
  Recipient mailto:someone@external.example
  LeaseDuration 0
</Subscription>
"""


_DEMO_CUPSD_LEGACY = """# OCupsX demo — legacy CUPS 1.x style server
Listen 192.168.1.10:631
SSLListen *:443
Browsing On
BrowseLocalProtocols dnssd
BrowseRemoteProtocols cups
BrowseAllow all
BrowseAddress @LOCAL
DefaultAuthType None
DefaultEncryption IfRequested
"""


_DEMO_EXPECT: Dict[str, List[str]] = {
    "etc-cups": ["OCP-" + n for n in (
        "001 002 004 005 006 009 010 011 012 013 015 016 017 018 019 020 021 022 023 024 025 026 028 031 "
        "032 033 040 042 043 044 045 050 051 052 053 054 055 056 057 060 062 063 064 065 066 067 068 069 "
        "070 071 072 073 074 075 076 080 081 082 083 084 085 086 087 088 089 090 091 100 101 102 103 104 "
        "105 110 111 112 113 114 115 116 120 121 122 123 130 131 132 "
    ).split()],
    "legacy": ["OCP-" + n for n in "003 014 027 030 041 046 066 067".split()],
    "browsed-default": ["OCP-" + n for n in "061 062".split()],
}


_DEMO_EXPECT_PASS: List[str] = ["OCP-008", "OCP-034", "OCP-047"]


def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _demo_dir(p: Path, mode: int, files: Dict[str, int]) -> None:
    p.mkdir(parents=True, exist_ok=True)
    for rel, fm in files.items():
        _demo_write(p / rel, "DEMO-DATA\n", fm)
    for dp, _dn, _fn in os.walk(p):
        os.chmod(dp, mode)


def _demo_check(rep: Optional[Dict[str, Any]], expect: List[str], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid in expect:
        why = RULES[rid]["title"]
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)


def _demo_hardened_text(kind: str, base: Path) -> str:
    t = HARDENED_TEMPLATES[kind][1]
    for a, b in (("/var/spool/cups", "/spool"), ("/var/log/cups", "/log"), ("/etc/cups/ssl", "/ssl"),
                 ("/usr/lib/cups", "/serverbin")):
        t = t.replace(a, str(base) + b)
    return t


def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    sub = lambda t: t.replace("@D@", str(w))  # noqa: E731
    wc = w / "etc-cups"
    _demo_dir(w / "tmpdir", 0o777, {})
    _demo_dir(w / "serverbin", 0o777, {"backend/usb": 0o755})
    _demo_dir(w / "log", 0o777, {})
    _demo_write(w / "log" / "error_log", "E [demo] error\n", 0o644)
    _demo_write(w / "log" / "access_log", "localhost - - [demo]\n", 0o644)
    _demo_dir(w / "ssl", 0o755, {})
    _demo_write(w / "ssl" / "server.crt", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(w / "ssl" / "server.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o644)
    _demo_write(wc / "cupsd.conf", _DEMO_CUPSD_WEAK, 0o666)
    _demo_write(wc / "cups-files.conf", sub(_DEMO_FILES_WEAK), 0o664)
    _demo_write(wc / "printers.conf", _DEMO_PRINTERS_WEAK, 0o644)
    _demo_write(wc / "client.conf", _DEMO_CLIENT_WEAK, 0o644)
    _demo_write(wc / "cups-browsed.conf", _DEMO_BROWSED_WEAK, 0o644)
    _demo_write(wc / "snmp.conf", _DEMO_SNMP_WEAK, 0o644)
    _demo_write(wc / "subscriptions.conf", _DEMO_SUBS_WEAK, 0o600)
    _demo_write(w / "legacy" / "cupsd.conf", _DEMO_CUPSD_LEGACY, 0o640)
    _demo_write(w / "browsed-default" / "cups-browsed.conf", _DEMO_BROWSED_DEFAULT, 0o644)
    # hardened
    hc = h / "etc-cups"
    _demo_dir(h / "spool", 0o710, {})
    _demo_dir(h / "spool" / "tmp", 0o770, {})
    os.chmod(h / "spool" / "tmp", 0o1770)
    _demo_dir(h / "serverbin", 0o755, {"backend/ipp": 0o755})
    _demo_dir(h / "log", 0o750, {})
    _demo_write(h / "log" / "error_log", "E [demo]\n", 0o640)
    _demo_dir(h / "ssl", 0o700, {})
    _demo_write(h / "ssl" / "server.crt", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(h / "ssl" / "server.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    for kind, mode in (("cupsd", 0o640), ("files", 0o640), ("client", 0o644), ("browsed", 0o644),
                       ("printers", 0o600)):
        _demo_write(hc / HARDENED_TEMPLATES[kind][0], _demo_hardened_text(kind, h), mode)
    return {"weak": [wc, w / "legacy", w / "browsed-default"], "hard": [hc]}


def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ocupsx-demo-"))
    rc = 0
    saved = {k: CONFIG.get(k) for k in ("check_perms", "check_logs", "show_secrets")}
    CONFIG.update({"check_perms": True, "check_logs": True, "show_secrets": False})
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        ctx = Ctx(None)
        res_w = audit_targets(built["weak"], ctx)
        res_h = audit_targets(built["hard"], ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by: Dict[str, Dict[str, Any]] = {}
        for r in res_w["reports"]:
            rp = Path(r["path"])
            by[rp.name if rp.is_dir() else rp.parent.name] = r
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
        r = by.get("etc-cups")
        if r and r["score"]["grade"] not in ("E", "F"):
            err("weak etc-cups graded " + r["score"]["grade"] + " (expected E/F)")
            missed.append("grade-etc-cups")
        section("hardened baseline (cupsd + cups-files + client + cups-browsed + printers)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened set: no medium/high/critical findings (grade " + r["score"]["grade"] + ", score " +
                   str(r["score"]["score"]) + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS:
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    leaked = [x for x in _DEMO_SECRETS if x in txt]
                    if leaked:
                        raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        CONFIG.update(saved)
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc


def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OCP-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  file        : " + {"all": "all CUPS files"}.get(r["product"], COMPONENTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
