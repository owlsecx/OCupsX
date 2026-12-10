from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .knowledge_base import ADMIN_OPS, _BROAD_GROUPS, _DANGEROUS_BACKENDS, _KEYSETS, _LOADER_ENV, _LOCAL_BACKENDS, _MOVED_TO_FILES, _OWNER_SENSITIVE_OPS, _PLAIN_BACKENDS
from .network_acl_helpers import _acl_values, access_of, allow_scope, host_scope, location_path, split_hostport
from .parser import finding
from .path_helpers_root_aware import Node, file_mode, is_group_readable, is_group_writable, is_sticky, is_world_readable, is_world_writable, mode_str, parse_int, parse_mode, parse_seconds, parse_size, tb
from .secret_masking import Site, closest, mask_uri, uri_parts

def check_listen(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    L = s.listeners()
    if not L:
        ff.append(s.f("OCP-007", "cupsd"))
        return ff
    for n, v, sc in L:
        ev = n.name + " " + v
        if n.key in ("sslport", "ssllisten") and sc == "any":
            ff.append(s.f("OCP-046", "cupsd", n, ev))
        elif sc == "any":
            ff.append(s.f("OCP-001", "cupsd", n, ev))
        elif sc == "public":
            ff.append(s.f("OCP-002", "cupsd", n, ev))
        elif sc in ("private", "hostname"):
            ff.append(s.f("OCP-003", "cupsd", n, ev,
                          severity="low" if sc == "private" else "medium"))
    if all(sc in ("loopback", "unix") for _n, _v, sc in L):
        ff.append(s.f("OCP-008", "cupsd", evidence=", ".join(v for _n, v, _s in L)))
    return ff


def check_server_misc(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    net = s.networked()
    wi = s.node("cupsd", "WebInterface")
    if wi is not None and tb(wi.args) and net:
        ff.append(s.f("OCP-004", "cupsd", wi, "WebInterface " + wi.args + " (listener " + s.exposure() + ")"))
    for n in s.nodes("cupsd", "ServerAlias"):
        if "*" in n.words():
            ff.append(s.f("OCP-005", "cupsd", n, "ServerAlias " + n.args))
    hl = s.node("cupsd", "HostNameLookups")
    if hl is not None and hl.args.strip().lower() in ("on", "yes", "true", "double"):
        ff.append(s.f("OCP-006", "cupsd", hl, "HostNameLookups " + hl.args,
                      severity="info" if hl.args.strip().lower() == "double" else None))
    st = s.node("cupsd", "ServerTokens")
    if st is not None and st.args.strip().lower() in ("full", "os", "minor", "minimal"):
        ff.append(s.f("OCP-113", "cupsd", st, "ServerTokens " + st.args))
    sa = s.node("cupsd", "ServerAdmin")
    if sa is not None and "@" in sa.args:
        ff.append(s.f("OCP-115", "cupsd", sa, "ServerAdmin " + sa.args))
    ds = s.node("cupsd", "DefaultShared")
    if ds is not None and tb(ds.args):
        ff.append(s.f("OCP-069", "cupsd", ds, "DefaultShared " + ds.args,
                      severity="medium" if net else "low"))
    for n in s.nodes("cupsd", "SetEnv") + s.nodes("cupsd", "PassEnv"):
        w = n.words()
        if w and w[0].lower() in _LOADER_ENV:
            ff.append(s.f("OCP-090", "cupsd", n, n.name + " " + n.args,
                          severity="low" if n.key == "passenv" else None))
    return ff


def _is_admin_path(p: str) -> bool:
    return p == "/admin" or p.startswith("/admin/")


def check_locations(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("cupsd")
    if t is None:
        return ff
    locs = s.locations()
    net = s.networked()
    if "/" not in locs:
        ff.append(s.f("OCP-014", "cupsd", None, "no <Location /> block"))
    for path, b in locs.items():
        scope, ev = access_of(b)
        tag = "<Location " + path + "> "
        order = b.get("Order", "").lower().replace(" ", "")
        if order == "deny,allow" and not b.directives("Deny"):
            ff.append(s.f("OCP-015", "cupsd", b, tag + "Order deny,allow, no Deny"))
        for n in b.directives("Allow"):
            for v in _acl_values(n):
                sc = allow_scope(v)
                if sc == "broad":
                    ff.append(s.f("OCP-017", "cupsd", n, tag + "Allow " + v))
                elif sc == "host":
                    ff.append(s.f("OCP-018", "cupsd", n, tag + "Allow " + v))
        enc = b.get("Encryption", "").lower()
        if enc == "never":
            ff.append(s.f("OCP-044", "cupsd", b.last("Encryption"), tag + "Encryption Never"))
        sat = b.get("Satisfy", "").lower()
        auth = b.get("AuthType", "").lower()
        req = b.get("Require", "")
        if auth == "basic":
            ff.append(s.f("OCP-033", "cupsd", b.last("AuthType"), tag + "AuthType Basic"))
        if auth in ("basic", "default") and (auth == "basic" or s.default_auth() == "basic") and net and \
                enc != "required" and s.default_encryption() != "required":
            ff.append(s.f("OCP-031", "cupsd", b, tag + "AuthType " + b.get("AuthType") + ", Encryption " +
                          (b.get("Encryption") or s.val("cupsd", "DefaultEncryption", "default"))))
        remote = scope in ("all", "broad", "public", "local", "host")
        if path == "/":
            if scope == "all" and net:
                ff.append(s.f("OCP-010", "cupsd", b, tag + ev))
            continue
        if not _is_admin_path(path):
            continue
        if sat == "any" and auth and auth != "none":
            ff.append(s.f("OCP-019", "cupsd", b.last("Satisfy"), tag + "Satisfy any"))
        if not auth or auth == "none" or not req:
            ff.append(s.f("OCP-020", "cupsd", b, tag + "AuthType " + (b.get("AuthType") or "-") +
                          ", Require " + (req or "-"),
                          severity="high" if (remote and net) else "medium"))
        elif req.lower().split()[0] == "valid-user":
            ff.append(s.f("OCP-021", "cupsd", b.last("Require"), tag + "Require " + req))
        if not net or not remote:
            continue
        if scope == "local" or scope == "host":
            ff.append(s.f("OCP-016", "cupsd", b, tag + ev))
            sev_admin = "high"
        else:
            sev_admin = None
        if path == "/admin/conf":
            ff.append(s.f("OCP-012", "cupsd", b, tag + ev, severity=sev_admin))
        elif path == "/admin/log":
            ff.append(s.f("OCP-013", "cupsd", b, tag + ev))
        else:
            ff.append(s.f("OCP-011", "cupsd", b, tag + ev, severity=sev_admin))
    # effective remote admin (cupsctl --remote-admin)
    adm = s.location_for("/admin")
    if adm is not None and net:
        sc, ev = access_of(adm)
        if sc in ("all", "broad", "public", "local", "host"):
            ff.append(s.f("OCP-009", "cupsd", adm, "listener " + s.exposure() + " + <Location " +
                          location_path(adm) + "> " + ev,
                          severity="high" if sc in ("all", "broad", "public") else None))
    # pass: admin restricted
    if "/admin" in locs:
        good = True
        for path in ("/admin", "/admin/conf", "/admin/log"):
            b = s.location_for(path)
            if b is None:
                good = False
                break
            sc, _ev = access_of(b)
            req = b.get("Require", "").lower()
            if sc not in ("loopback",) or not req or "valid-user" in req or b.get("AuthType", "").lower() in ("", "none"):
                good = False
        if good:
            ff.append(s.f("OCP-034", "cupsd", locs["/admin"], "/admin, /admin/conf, /admin/log: localhost + auth"))
    return ff


def _limit_ops(b: Node) -> Set[str]:
    return {w.lower() for w in b.words()}


def check_policies(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("cupsd")
    if t is None:
        return ff
    pol = s.policies()
    if not pol:
        ff.append(s.f("OCP-027", "cupsd", None, "no <Policy> blocks"))
    elif "default" not in pol:
        ff.append(s.f("OCP-027", "cupsd", None, "policies: " + ", ".join(sorted(pol))))
    dp = s.node("cupsd", "DefaultPolicy")
    if dp is not None and pol and dp.args.strip().lower() not in pol:
        ff.append(s.f("OCP-028", "cupsd", dp, "DefaultPolicy " + dp.args + " (defined: " + ", ".join(sorted(pol)) + ")"))
    for name, p in pol.items():
        tag = "<Policy " + p.args + "> "
        for d in ("JobPrivateAccess", "JobPrivateValues", "SubscriptionPrivateAccess", "SubscriptionPrivateValues"):
            n = p.last(d)
            if n is None:
                continue
            v = n.args.strip().lower()
            bad = (d.endswith("Access") and v == "all") or (d.endswith("Values") and v == "none")
            if bad:
                rid = "OCP-025" if d.startswith("Job") else "OCP-026"
                ff.append(s.f(rid, "cupsd", n, tag + d + " " + n.args))
        for lim in p.blocks():
            if lim.key not in ("limit", "limitexcept"):
                continue
            ops = _limit_ops(lim)
            ltag = tag + "<" + lim.name + " " + " ".join(sorted(ops))[:60] + "> "
            auth = lim.get("AuthType", "").lower()
            req = lim.get("Require", "")
            if any(allow_scope(v) == "all" for n in lim.directives("Allow") for v in _acl_values(n)):
                ff.append(s.f("OCP-023", "cupsd", lim, ltag + "Allow all",
                              severity="high" if ops & ADMIN_OPS else None))
            if lim.key == "limitexcept":
                continue
            admin = ops & ADMIN_OPS
            if admin:
                if not req or auth == "none":
                    ff.append(s.f("OCP-022", "cupsd", lim, ltag + "AuthType " + (lim.get("AuthType") or "-") +
                                  ", Require " + (req or "-")))
                elif req.lower().split()[0] == "valid-user":
                    ff.append(s.f("OCP-021", "cupsd", lim.last("Require"), ltag + "Require " + req))
                if lim.get("Satisfy", "").lower() == "any":
                    ff.append(s.f("OCP-019", "cupsd", lim.last("Satisfy"), ltag + "Satisfy any"))
            owner = ops & _OWNER_SENSITIVE_OPS
            if owner and not admin:
                if "@owner" not in req.lower() and "valid-user" not in req.lower():
                    ff.append(s.f("OCP-024", "cupsd", lim, ltag + "Require " + (req or "-")))
    # printers' OpPolicy references
    for pr in s.printers() + s.classes():
        op = pr.last("OpPolicy")
        if op is not None and pol and op.args.strip().lower() not in pol:
            ff.append(s.f("OCP-028", "printers", op, pr.name + " " + pr.args + ": OpPolicy " + op.args,
                          severity="low"))
    return ff


def check_auth_tls(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if s.tree("cupsd") is None:
        return ff
    net = s.networked()
    dat = s.node("cupsd", "DefaultAuthType")
    if dat is not None and dat.args.strip().lower() == "none":
        ff.append(s.f("OCP-030", "cupsd", dat, "DefaultAuthType None", severity="medium" if net else "low"))
    de = s.node("cupsd", "DefaultEncryption")
    dev = de.args.strip().lower() if de is not None else ""
    if dev == "never":
        ff.append(s.f("OCP-040", "cupsd", de, "DefaultEncryption Never", severity="high" if net else "medium"))
    elif dev == "ifrequested" and net:
        ff.append(s.f("OCP-041", "cupsd", de, "DefaultEncryption IfRequested"))
    elif dev and dev not in ("required", "ifrequested", "never"):
        ff.append(s.f("OCP-136", "cupsd", de, "DefaultEncryption " + de.args))
    if net and s.default_auth() == "basic" and dev in ("never", "ifrequested") and not s.locations():
        ff.append(s.f("OCP-031", "cupsd", de, "DefaultAuthType Basic + DefaultEncryption " + de.args))
    so = s.node("cupsd", "SSLOptions")
    opts = {w.lower() for w in so.words()} if so is not None else set()
    weak = sorted(o for o in opts if o in ("allowssl3", "allowrc4", "allowdh"))
    if weak:
        ff.append(s.f("OCP-042", "cupsd", so, "SSLOptions " + so.args))
    minv = [o for o in opts if o.startswith("mintls")]
    if any(o in ("mintls1.0", "mintls1.1") for o in minv):
        ff.append(s.f("OCP-043", "cupsd", so, "SSLOptions " + so.args))
    elif not minv and net and so is not None:
        ff.append(s.f("OCP-043", "cupsd", so, "SSLOptions without MinTLS1.2", severity="low"))
    if dev in ("required", "") and de is not None and any(o in ("mintls1.2", "mintls1.3") for o in minv) and not weak:
        ff.append(s.f("OCP-047", "cupsd", de, "DefaultEncryption " + de.args + ", SSLOptions " +
                      (so.args if so is not None else "-")))
    return ff


def check_browsing_cupsd(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if s.tree("cupsd") is None:
        return ff
    br = s.node("cupsd", "Browsing")
    browsing = tb(br.args) if br is not None else True
    blp = s.val("cupsd", "BrowseLocalProtocols", "dnssd").lower()
    if browsing and "dnssd" in blp and s.networked() and br is not None:
        ff.append(s.f("OCP-067", "cupsd", br, "Browsing " + br.args + ", BrowseLocalProtocols " + blp))
    for n in s.nodes("cupsd", "BrowseRemoteProtocols") + s.nodes("cupsd", "BrowseProtocols"):
        if "cups" in n.args.lower().split():
            ff.append(s.f("OCP-066", "cupsd", n, n.name + " " + n.args))
    for n in s.nodes("cupsd", "BrowseAllow"):
        if any(allow_scope(v) == "all" for v in _acl_values(n)):
            ff.append(s.f("OCP-066", "cupsd", n, "BrowseAllow " + n.args))
    for n in s.nodes("cupsd", "BrowseAddress"):
        ff.append(s.f("OCP-066", "cupsd", n, "BrowseAddress " + n.args, severity="low"))
    return ff


def check_jobs_logging(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if s.tree("cupsd") is None:
        return ff
    budget = int(CONFIG.get("max_preserve_hours", 24)) * 3600
    pf = s.node("cupsd", "PreserveJobFiles")
    if pf is not None:
        secs = parse_seconds(pf.args)
        if secs == -1:
            ff.append(s.f("OCP-100", "cupsd", pf, "PreserveJobFiles " + pf.args + " (forever)"))
        elif secs is not None and secs > budget:
            ff.append(s.f("OCP-100", "cupsd", pf, "PreserveJobFiles " + pf.args, severity="low"))
        elif secs is None:
            ff.append(s.f("OCP-136", "cupsd", pf, "PreserveJobFiles " + pf.args))
    ph = s.node("cupsd", "PreserveJobHistory")
    if ph is not None:
        secs = parse_seconds(ph.args)
        if secs == -1 or (secs is not None and secs > budget * 30):
            ff.append(s.f("OCP-101", "cupsd", ph, "PreserveJobHistory " + ph.args))
    for k in ("MaxJobs", "MaxJobsPerUser", "MaxJobsPerPrinter"):
        n = s.node("cupsd", k)
        if n is not None and parse_int(n.args) == 0:
            ff.append(s.f("OCP-102", "cupsd", n, k + " 0"))
    lrb = s.node("cupsd", "LimitRequestBody")
    if lrb is not None and parse_size(lrb.args) == 0:
        ff.append(s.f("OCP-103", "cupsd", lrb, "LimitRequestBody 0"))
    for k, lim in (("MaxClients", 2000), ("MaxClientsPerHost", 500), ("MaxCopies", 10000), ("Timeout", 3600),
                   ("MaxSubscriptions", 10000)):
        n = s.node("cupsd", k)
        if n is None:
            continue
        v = parse_seconds(n.args) if k == "Timeout" else parse_int(n.args)
        if v is None:
            ff.append(s.f("OCP-136", "cupsd", n, k + " " + n.args))
        elif v > lim or (k == "Timeout" and v == 0):
            ff.append(s.f("OCP-104", "cupsd", n, k + " " + n.args))
    ll = s.node("cupsd", "LogLevel")
    if ll is not None:
        lv = ll.args.strip().lower()
        if lv in ("debug", "debug2"):
            ff.append(s.f("OCP-110", "cupsd", ll, "LogLevel " + ll.args))
        elif lv not in ("none", "emerg", "alert", "crit", "error", "warn", "notice", "info"):
            ff.append(s.f("OCP-136", "cupsd", ll, "LogLevel " + ll.args))
    al = s.node("cupsd", "AccessLogLevel")
    if al is not None and al.args.strip().lower() == "all":
        ff.append(s.f("OCP-111", "cupsd", al, "AccessLogLevel all"))
    ml = s.node("cupsd", "MaxLogSize")
    if ml is not None:
        sz = parse_size(ml.args)
        if sz == 0:
            ff.append(s.f("OCP-112", "cupsd", ml, "MaxLogSize 0 (rotation disabled)"))
        elif sz is not None and sz > int(CONFIG.get("max_log_mb", 100)) * 1024 * 1024:
            ff.append(s.f("OCP-112", "cupsd", ml, "MaxLogSize " + ml.args))
    return ff


def check_misplaced(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("cupsd")
    if t is None:
        return ff
    for n in t.directives():
        if n.key in _MOVED_TO_FILES:
            ff.append(s.f("OCP-091", "cupsd", n, n.name + " " + n.args))
            # still evaluate the danger of what the admin intended
            if n.key == "filedevice" and tb(n.args):
                ff.append(s.f("OCP-080", "cupsd", n, "FileDevice " + n.args + " (in cupsd.conf)", severity="medium"))
    return ff


def _dir_writable_by_others(p: Path) -> bool:
    return p.exists() and (is_world_writable(p) or is_group_writable(p))


def check_files_conf(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("files")
    if t is None:
        return ff
    fd = t.last("FileDevice")
    if fd is not None and tb(fd.args):
        ff.append(s.f("OCP-080", "files", fd, "FileDevice " + fd.args))
    sg = t.last("SystemGroup")
    if sg is None:
        ff.append(s.f("OCP-092", "files", None, "SystemGroup not set"))
    else:
        groups = [g.lower() for g in re.split(r"[\s,]+", sg.args) if g]
        broad = [g for g in groups if g in _BROAD_GROUPS]
        if broad:
            ff.append(s.f("OCP-081", "files", sg, "SystemGroup " + sg.args))
    for k in ("User", "Group"):
        n = t.last(k)
        if n is not None and n.args.strip().lower() in ("root", "0", "wheel"):
            ff.append(s.f("OCP-082", "files", n, k + " " + n.args))
    for key, bad, rid in (("RemoteRoot", "root", "OCP-032"), ("Sandboxing", "relaxed", "OCP-083"),
                          ("FatalErrors", "none", "OCP-084")):
        n = t.last(key)
        if n is not None and n.args.strip().lower() == bad:
            ff.append(s.f(rid, "files", n, key + " " + n.args))
    cfp = t.last("ConfigFilePerm")
    if cfp is not None:
        m = parse_mode(cfp.args)
        if m is None:
            ff.append(s.f("OCP-136", "files", cfp, "ConfigFilePerm " + cfp.args))
        elif m & 0o022 or m & 0o004:
            ff.append(s.f("OCP-085", "files", cfp, "ConfigFilePerm " + cfp.args,
                          severity="high" if m & 0o002 else None))
    lfp = t.last("LogFilePerm")
    if lfp is not None:
        m = parse_mode(lfp.args)
        if m is not None and m & 0o006:
            ff.append(s.f("OCP-086", "files", lfp, "LogFilePerm " + lfp.args,
                          severity="high" if m & 0o002 else None))
    csc = t.last("CreateSelfSignedCerts")
    if csc is not None and tb(csc.args) and s.networked():
        ff.append(s.f("OCP-045", "files", csc, "CreateSelfSignedCerts " + csc.args))
    for k in ("RequestRoot", "TempDir"):
        n = t.last(k)
        if n is None:
            continue
        p = s.resolve(n.args)
        v = n.args.rstrip("/")
        if v in ("/tmp", "/var/tmp", "/dev/shm"):
            ff.append(s.f("OCP-087", "files", n, k + " " + n.args + " (shared temp dir)"))
        elif p.exists() and is_world_writable(p) and not is_sticky(p):
            ff.append(s.f("OCP-087", "files", n, k + " " + n.args + " mode " + mode_str(p)))
        elif k == "RequestRoot" and p.is_dir() and CONFIG.get("check_perms", True):
            m = file_mode(p) or 0
            if m & 0o005:
                ff.append(s.f("OCP-124", "files", n, "RequestRoot " + n.args + " mode " + mode_str(p)))
    for k in ("ServerBin", "DataDir"):
        n = t.last(k)
        if n is None:
            continue
        p = s.resolve(n.args)
        if _dir_writable_by_others(p):
            ff.append(s.f("OCP-088", "files", n, k + " " + n.args + " mode " + mode_str(p)))
        elif n.args.startswith(("/home/", "/dev/shm/")):
            ff.append(s.f("OCP-088", "files", n, k + " " + n.args, severity="medium"))
    for k in ("AccessLog", "ErrorLog", "PageLog"):
        n = t.last(k)
        if n is None:
            continue
        v = n.args.strip()
        if v.lower() in ("syslog", "stderr", "none", ""):
            continue
        if not v.startswith("/"):
            ff.append(s.f("OCP-089", "files", n, k + " " + v + " (relative)"))
            continue
        lp = s.resolve(v.replace("%s", "error"))
        if os.path.dirname(v) in ("/tmp", "/var/tmp", "/dev/shm") or _dir_writable_by_others(lp.parent):
            ff.append(s.f("OCP-089", "files", n, k + " " + v, severity="medium"))
    for n in t.directives("SetEnv"):
        w = n.words()
        if w and w[0].lower() in _LOADER_ENV:
            ff.append(s.f("OCP-090", "files", n, "SetEnv " + n.args))
    return ff


def check_keychain(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    kc = s.node("files", "ServerKeychain")
    cands: List[Path] = []
    if kc is not None:
        cands.append(s.resolve(kc.args))
    elif s.base is not None:
        cands.append(s.base / "ssl")
    for d in cands:
        if not d.is_dir():
            continue
        try:
            entries = sorted(d.iterdir())[:200]
        except OSError:
            continue
        for e in entries:
            if not e.is_file() or not (e.suffix.lower() in (".key", ".pem") and
                                       ("key" in e.name.lower() or e.suffix.lower() == ".key")):
                continue
            if is_world_readable(e) or is_group_readable(e):
                ff.append(s.f("OCP-123", "files", kc, s.ctx.display(e) + " mode " + mode_str(e),
                              severity="high" if is_world_readable(e) else "medium"))
    return ff


def check_logs_on_disk(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_logs", True) or not CONFIG.get("check_perms", True):
        return ff
    paths: List[Tuple[Optional[Node], Path]] = []
    for k in ("AccessLog", "ErrorLog", "PageLog"):
        n = s.node("files", k)
        if n is not None and n.args.startswith("/"):
            paths.append((n, s.resolve(n.args.replace("%s", k.lower()[:-3]))))
    if not paths and s.ctx.root is not None:
        for nm in ("access_log", "error_log", "page_log"):
            paths.append((None, s.ctx.real("/var/log/cups/" + nm)))
    for n, p in paths:
        if p.is_file() and is_world_readable(p):
            ff.append(s.f("OCP-114", "files", n, s.ctx.display(p) + " mode " + mode_str(p)))
    return ff


def check_printers(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    prs = s.printers()
    if s.tree("printers") is None:
        return ff
    net = s.networked()
    default_shared = tb(s.val("cupsd", "DefaultShared", "yes")) is not False
    file_dev = tb(s.val("files", "FileDevice", "no")) is True
    shared_n = 0
    for pr in prs:
        tag = pr.name + " " + pr.args + ": "
        sh = pr.last("Shared")
        shared = tb(sh.args) if sh is not None else default_shared
        if shared:
            shared_n += 1
            if net:
                ff.append(s.f("OCP-070", "printers", sh or pr, tag + "Shared " + (sh.args if sh else "(DefaultShared)")))
            if not pr.has("AllowUser") and not pr.has("DenyUser") and net:
                ff.append(s.f("OCP-074", "printers", pr, tag + "no AllowUser/DenyUser"))
        du = pr.last("DeviceURI")
        if du is None:
            continue
        u = uri_parts(du.args)
        sch = u["scheme"]
        muri = mask_uri(du.args)
        if u["password"]:
            ff.append(s.f("OCP-071", "printers", du, tag + "DeviceURI " + muri))
        if sch == "file":
            ff.append(s.f("OCP-073", "printers", du, tag + "DeviceURI " + muri,
                          severity="high" if file_dev or not u["path"].startswith("/dev/") else "medium"))
        elif sch in _DANGEROUS_BACKENDS:
            ff.append(s.f("OCP-075", "printers", du, tag + "DeviceURI " + muri))
        elif sch and sch not in _LOCAL_BACKENDS:
            ff.append(s.f("OCP-075", "printers", du, tag + "custom backend '" + sch + "'", severity="low"))
        if sch in _PLAIN_BACKENDS and u["host"] and host_scope(u["host"]) not in ("loopback",):
            if sch == "lpd":
                ff.append(s.f("OCP-076", "printers", du, tag + "DeviceURI " + muri))
            elif sch not in ("dnssd", "mdns", "beh"):
                ff.append(s.f("OCP-072", "printers", du, tag + "DeviceURI " + muri,
                              severity="medium" if host_scope(u["host"]) == "public" else None))
    for cl in s.classes():
        sh = cl.last("Shared")
        if sh is not None and tb(sh.args) and net:
            ff.append(s.f("OCP-070", "classes", sh, cl.name + " " + cl.args + ": Shared Yes", severity="low"))
    ff.append(s.f("OCP-077", "printers", None, str(len(prs)) + " queue(s), " + str(shared_n) + " shared"))
    return ff


def check_subscriptions(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("subscriptions")
    if t is None:
        return ff
    for b in t.blocks("Subscription"):
        r = b.last("Recipient")
        if r is None:
            continue
        sch = uri_parts(r.args)["scheme"]
        if sch in ("mailto", "rss", "http", "https", "ipp", "ipps", "xmpp", "smtp"):
            ev = "Subscription " + b.args + ": Recipient " + (mask_uri(r.args) if sch != "mailto" else
                                                                re.sub(r"(?<=.).(?=[^@]*@)", "*", r.args))
            ff.append(s.f("OCP-105", "subscriptions", r, ev))
    return ff


_CLIENT_BOOL_RULES: List[Tuple[str, bool, str]] = [
    ("ValidateCerts", False, "OCP-051"), ("AllowAnyRoot", True, "OCP-052"),
    ("AllowExpiredCerts", True, "OCP-053"), ("TrustOnFirstUse", True, "OCP-055"),
]


def check_client(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("client")
    if t is None:
        return ff
    enc = t.last("Encryption")
    ev = enc.args.strip().lower() if enc is not None else ""
    if ev == "never":
        ff.append(s.f("OCP-050", "client", enc, "Encryption Never"))
    for key, bad, rid in _CLIENT_BOOL_RULES:
        n = t.last(key)
        if n is not None and tb(n.args) is bad:
            ff.append(s.f(rid, "client", n, key + " " + n.args))
    so = t.last("SSLOptions")
    if so is not None:
        opts = {w.lower() for w in so.words()}
        if opts & {"allowssl3", "allowrc4", "allowdh"}:
            ff.append(s.f("OCP-054", "client", so, "SSLOptions " + so.args))
        elif opts & {"mintls1.0", "mintls1.1"}:
            ff.append(s.f("OCP-043", "client", so, "client SSLOptions " + so.args, severity="low"))
    for sn in t.directives("ServerName"):
        v = sn.args.strip()
        if v.startswith("/") or not v:
            continue
        host, port = split_hostport(v)
        if host_scope(host) != "loopback" and ev != "required" and port != 443:
            ff.append(s.f("OCP-056", "client", sn, "ServerName " + v + ", Encryption " + (enc.args if enc else "default")))
    us = t.last("User")
    if us is not None and us.args.strip().lower() == "root":
        ff.append(s.f("OCP-057", "client", us, "User root"))
    return ff


def check_browsed(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("browsed")
    if t is None:
        return ff
    brp = t.last("BrowseRemoteProtocols")
    if brp is None:
        ff.append(s.f("OCP-061", "browsed", None, "BrowseRemoteProtocols not set"))
        protos: Set[str] = {"dnssd", "cups"}
    else:
        protos = {w.lower() for w in re.split(r"[\s,]+", brp.args) if w}
        if "cups" in protos:
            ff.append(s.f("OCP-060", "browsed", brp, "BrowseRemoteProtocols " + brp.args))
    for n in t.directives("BrowseProtocols"):
        if "cups" in n.args.lower().split():
            ff.append(s.f("OCP-060", "browsed", n, "BrowseProtocols " + n.args,
                          severity="critical" if "cups" in protos else "high"))
    listening = bool(protos - {"none"})
    allows = t.directives("BrowseAllow")
    order = t.get("BrowseOrder", "").lower().replace(" ", "")
    if listening:
        if any(allow_scope(v) == "all" for n in allows for v in _acl_values(n)):
            n = next(n for n in allows if any(allow_scope(v) == "all" for v in _acl_values(n)))
            ff.append(s.f("OCP-062", "browsed", n, "BrowseAllow " + n.args))
        elif not allows and order != "allow,deny":
            ff.append(s.f("OCP-062", "browsed", None, "no BrowseAllow (announcements from any host accepted)",
                          severity="high" if "cups" in protos else "medium"))
        else:
            for n in allows:
                for v in _acl_values(n):
                    if allow_scope(v) == "broad":
                        ff.append(s.f("OCP-017", "browsed", n, "BrowseAllow " + v))
    cq = t.last("CreateIPPPrinterQueues")
    if cq is not None and cq.args.strip().lower() in ("all", "everywhere", "driverless", "localonly", "yes"):
        ff.append(s.f("OCP-063", "browsed", cq, "CreateIPPPrinterQueues " + cq.args,
                      severity="low" if cq.args.strip().lower() == "localonly" else None))
    for k in ("NewIPPPrinterQueuesShared", "NewBrowsePollQueuesShared", "AllowResharingRemoteCUPSPrinters"):
        n = t.last(k)
        if n is not None and tb(n.args):
            ff.append(s.f("OCP-064", "browsed", n, k + " " + n.args))
    for n in t.directives("BrowsePoll"):
        host, port = split_hostport(n.args.split()[0] if n.args else "")
        if host and host_scope(host) not in ("loopback",) and port != 443:
            ff.append(s.f("OCP-065", "browsed", n, "BrowsePoll " + n.args))
    dl = t.last("DebugLogging")
    if dl is not None and dl.args.strip().lower() not in ("none", "no", "off", ""):
        ff.append(s.f("OCP-068", "browsed", dl, "DebugLogging " + dl.args))
    return ff


def check_snmp(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = s.tree("snmp")
    if t is None:
        return ff
    for n in t.directives("Community"):
        for c in n.words():
            if c.lower() in ("public", "private"):
                ff.append(s.f("OCP-116", "snmp", n, "Community " + c,
                              severity="medium" if c.lower() == "private" else None))
    return ff


_BLOCK_NAMES: Set[str] = {"location", "policy", "limit", "limitexcept", "printer", "defaultprinter", "class",
                          "defaultclass", "subscription", "job"}


def check_hygiene(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for kind, errs in s.errors.items():
        for msg, ln in errs:
            ff.append(finding("OCP-131", file=s.disp(kind), line=ln, evidence=msg))
    for kind, root in s.trees.items():
        known = _KEYSETS.get(kind)
        if known is None:
            continue
        if kind == "cupsd":
            known = known | _MOVED_TO_FILES
        seen: Dict[Tuple[int, str], Node] = {}
        for n in root.walk():
            if n.is_block:
                if n.key not in _BLOCK_NAMES:
                    ff.append(finding("OCP-131", file=n.file, line=n.line, evidence="unknown block <" + n.name + ">"))
                continue
            if n.key not in known:
                sug = closest(n.key, known)
                ev = n.name + (" → did you mean " + sug + "?" if sug else " (unknown)")
                ff.append(finding("OCP-130", file=n.file, line=n.line, evidence=ev,
                                  severity="low" if sug else "info"))
                continue
            if n.key in ("listen", "allow", "deny", "serveralias", "browseallow", "browsedeny", "browsepoll",
                         "setenv", "passenv", "ssllisten", "port", "require", "browseaddress", "community",
                         "address", "servername", "browsefilter", "browseignore"):
                continue
            k = (id(n.parent), n.key)
            if k in seen:
                ff.append(finding("OCP-132", file=n.file, line=n.line,
                                  evidence=n.name + " also at line " + str(seen[k].line)))
            seen[k] = n
    return ff


def check_perms(s: Site) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    for kind, p in s.files.items():
        disp = s.ctx.display(p)
        if not p.exists():
            continue
        if is_world_writable(p):
            ff.append(finding("OCP-120", file=disp, evidence="mode " + mode_str(p)))
        elif is_group_writable(p):
            ff.append(finding("OCP-121", file=disp, evidence="mode " + mode_str(p)))
        if kind in ("printers", "classes", "subscriptions") and is_world_readable(p):
            creds = any(uri_parts(n.args)["password"] for n in s.trees.get(kind, Node("", "", 0, "")).walk()
                        if n.key == "deviceuri")
            ff.append(finding("OCP-122", file=disp, evidence="mode " + mode_str(p) +
                              (" — contains DeviceURI credentials" if creds else ""),
                              severity="high" if creds else None))
    return ff
