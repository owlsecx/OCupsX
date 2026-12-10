from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .configuration import CONFIG
from .finding_model import COMPONENTS
from .network_acl_helpers import listen_scope, location_path, scope_rank, split_hostport
from .parser import finding
from .path_helpers_root_aware import Ctx, Node, parse_cups

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]


_URI_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):(//)?(.*)$")


_QUERY_SECRET_RE = re.compile(r"(?i)([?&;](?:password|passwd|pass|pwd|secret|token|community)=)([^&;]+)")


def uri_parts(uri: str) -> Dict[str, Any]:
    """Split a CUPS device URI tolerantly (SMB user names may contain ';' and passwords '@')."""
    out: Dict[str, Any] = {"scheme": "", "user": "", "password": "", "host": "", "port": None, "path": "",
                           "raw": uri}
    m = _URI_RE.match((uri or "").strip())
    if not m:
        return out
    out["scheme"] = m.group(1).lower()
    rest = m.group(3)
    if not m.group(2):
        out["path"] = rest
        return out
    qpos = rest.find("?")
    region = rest if qpos < 0 else rest[:qpos]
    idx = region.rfind("@")
    tail = rest
    if idx >= 0:
        userinfo, tail = rest[:idx], rest[idx + 1:]
        if ":" in userinfo:
            out["user"], out["password"] = userinfo.split(":", 1)
        else:
            out["user"] = userinfo
    hs = tail.find("/")
    auth_host = tail if hs < 0 else tail[:hs]
    out["path"] = "" if hs < 0 else tail[hs:]
    h, p = split_hostport(auth_host)
    out["host"], out["port"] = h, p
    q = _QUERY_SECRET_RE.search(uri)
    if q and not out["password"]:
        out["password"] = q.group(2)
    return out


def mask_uri(uri: str) -> str:
    if CONFIG.get("show_secrets"):
        return uri
    u = uri_parts(uri)
    s = uri
    if u["password"]:
        s = s.replace(":" + u["password"] + "@", ":" + mask_secret(u["password"]) + "@")
        s = s.replace(u["password"], mask_secret(u["password"]))
    return _QUERY_SECRET_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)), s)


def closest(word: str, known: Set[str]) -> Optional[str]:
    m = difflib.get_close_matches(word.lower(), sorted(known), n=1, cutoff=0.82)
    return m[0] if m else None


FILE_KINDS: Dict[str, str] = {
    "cupsd.conf": "cupsd", "cups-files.conf": "files", "printers.conf": "printers",
    "classes.conf": "classes", "client.conf": "client", "cups-browsed.conf": "browsed",
    "snmp.conf": "snmp", "subscriptions.conf": "subscriptions", "lpoptions": "lpoptions",
}


_SNIFF: List[Tuple[str, re.Pattern]] = [
    ("printers", re.compile(r"^\s*<(Default)?Printer\s", re.M | re.I)),
    ("classes", re.compile(r"^\s*<(Default)?Class\s", re.M | re.I)),
    ("subscriptions", re.compile(r"^\s*<Subscription\s", re.M | re.I)),
    ("browsed", re.compile(r"^\s*(BrowseRemoteProtocols|CreateIPPPrinterQueues|BrowsePoll|"
                           r"CreateRemoteCUPSPrinterQueues|NewIPPPrinterQueuesShared)\b", re.M | re.I)),
    ("cupsd", re.compile(r"^\s*(<Location|<Policy|Listen\s|Port\s|DefaultEncryption|WebInterface)", re.M | re.I)),
    ("files", re.compile(r"^\s*(SystemGroup|FileDevice|RequestRoot|ServerBin|Sandboxing)\b", re.M | re.I)),
    ("client", re.compile(r"^\s*(ValidateCerts|AllowAnyRoot|AllowExpiredCerts|TrustOnFirstUse)\b", re.M | re.I)),
    ("snmp", re.compile(r"^\s*Community\s", re.M | re.I)),
]


def classify_file(p: Path, text: Optional[str] = None) -> Optional[str]:
    name = p.name.lower()
    for base in (name, re.sub(r"\.(bak|orig|dpkg-dist|rpmnew|default|sample|O)$", "", name)):
        if base in FILE_KINDS:
            return FILE_KINDS[base]
    if text is None:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")[:65536]
        except OSError:
            return None
    for kind, rx in _SNIFF:
        if rx.search(text):
            return kind
    return None


class Site:
    """A set of CUPS files that belong together (normally /etc/cups)."""

    def __init__(self, files: Dict[str, Path], ctx: Ctx, display: str) -> None:
        self.files = files
        self.ctx = ctx
        self.display = display
        self.trees: Dict[str, Node] = {}
        self.texts: Dict[str, str] = {}
        self.errors: Dict[str, List[Tuple[str, int]]] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.base: Optional[Path] = next(iter(files.values())).parent if files else None

    def load(self) -> "Site":
        for kind, p in self.files.items():
            disp = self.ctx.display(p)
            try:
                txt = p.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                self.read_errors.append((disp, str(e)))
                continue
            self.texts[kind] = txt
            root, errs = parse_cups(txt, disp)
            self.trees[kind] = root
            self.errors[kind] = errs
        return self

    # ── accessors ────────────────────────────────────────────
    def tree(self, kind: str) -> Optional[Node]:
        return self.trees.get(kind)

    def disp(self, kind: str) -> str:
        p = self.files.get(kind)
        return self.ctx.display(p) if p else COMPONENTS.get(kind, kind)

    def node(self, kind: str, name: str) -> Optional[Node]:
        t = self.trees.get(kind)
        return t.last(name) if t else None

    def val(self, kind: str, name: str, default: str = "") -> str:
        n = self.node(kind, name)
        return n.args if n is not None else default

    def nodes(self, kind: str, name: str) -> List[Node]:
        t = self.trees.get(kind)
        return t.directives(name) if t else []

    def f(self, rid: str, kind: str, n: Optional[Node] = None, evidence: str = "",
          severity: Optional[str] = None, title: Optional[str] = None, detail: str = "") -> Dict[str, Any]:
        return finding(rid, detail=detail, evidence=evidence, file=n.file if n is not None else self.disp(kind),
                       line=n.line if n is not None else 0, severity=severity, title=title)

    def resolve(self, p: str) -> Path:
        return self.ctx.real(p, self.base)

    # ── derived state ────────────────────────────────────────
    def listeners(self) -> List[Tuple[Node, str, str]]:
        """(node, value, scope) for Listen / Port / SSLListen / SSLPort in cupsd.conf."""
        out: List[Tuple[Node, str, str]] = []
        t = self.trees.get("cupsd")
        if not t:
            return out
        for n in t.directives():
            if n.key in ("listen", "ssllisten"):
                for v in n.words():
                    out.append((n, v, listen_scope(v)))
            elif n.key in ("port", "sslport"):
                out.append((n, n.args, "any"))
        return out

    def exposure(self) -> str:
        """Widest listener scope: none / unix / loopback / private / hostname / public / any."""
        sc = [s for _n, _v, s in self.listeners()]
        if not sc:
            return "none"
        return max(sc, key=scope_rank)

    def networked(self) -> bool:
        return scope_rank(self.exposure()) >= 2

    def locations(self) -> Dict[str, Node]:
        t = self.trees.get("cupsd")
        out: Dict[str, Node] = {}
        if t:
            for b in t.blocks("Location"):
                out[location_path(b)] = b
        return out

    def location_for(self, path: str) -> Optional[Node]:
        """Longest-prefix match like cupsdFindBest()."""
        locs = self.locations()
        path = path.rstrip("/") or "/"
        best: Optional[str] = None
        for lp in locs:
            if path == lp or path.startswith(lp.rstrip("/") + "/") or lp == "/":
                if best is None or len(lp) > len(best):
                    best = lp
        return locs.get(best) if best else None

    def policies(self) -> Dict[str, Node]:
        t = self.trees.get("cupsd")
        return {b.args.strip().lower(): b for b in t.blocks("Policy")} if t else {}

    def printers(self) -> List[Node]:
        t = self.trees.get("printers")
        return [b for b in t.blocks() if b.key in ("printer", "defaultprinter")] if t else []

    def classes(self) -> List[Node]:
        t = self.trees.get("classes")
        return [b for b in t.blocks() if b.key in ("class", "defaultclass")] if t else []

    def default_encryption(self) -> str:
        return self.val("cupsd", "DefaultEncryption", "Required").strip().lower()

    def default_auth(self) -> str:
        return self.val("cupsd", "DefaultAuthType", "Basic").strip().lower()
