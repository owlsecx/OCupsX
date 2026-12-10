from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .derived_state import check_auth_tls, check_browsed, check_browsing_cupsd, check_client, check_files_conf, check_hygiene, check_jobs_logging, check_keychain, check_listen, check_locations, check_logs_on_disk, check_misplaced, check_perms, check_policies, check_printers, check_server_misc, check_snmp, check_subscriptions
from .finding_model import COMPONENTS
from .network_acl_helpers import access_of, scope_rank
from .path_helpers_root_aware import tb
from .secret_masking import Site

def site_role(s: Site) -> str:
    if s.tree("cupsd") is None:
        if s.tree("browsed") is not None and len(s.trees) == 1:
            return "cups-browsed"
        if s.tree("client") is not None and len(s.trees) == 1:
            return "CUPS client"
        return "partial CUPS config"
    exp = s.exposure()
    shared = sum(1 for p in s.printers() if tb(p.get("Shared", "")) or
                 (not p.has("Shared") and tb(s.val("cupsd", "DefaultShared", "yes")) is not False))
    if scope_rank(exp) >= 2 and shared:
        return "network print server"
    if scope_rank(exp) >= 2:
        return "network-listening cupsd"
    return "local-only cupsd"


def site_summary(s: Site) -> Dict[str, Any]:
    out: Dict[str, Any] = {"role": site_role(s)}
    out["files"] = ", ".join(sorted(COMPONENTS.get(k, k) for k in s.trees))
    if s.tree("cupsd") is not None:
        out["listeners"] = ", ".join(v for _n, v, _s in s.listeners()) or "default"
        out["exposure"] = s.exposure()
        adm = s.location_for("/admin")
        out["admin_acl"] = access_of(adm)[0] if adm is not None else "default"
        out["encryption"] = s.val("cupsd", "DefaultEncryption", "Required (default)")
        out["auth_type"] = s.val("cupsd", "DefaultAuthType", "Basic (default)")
        out["web_ui"] = s.val("cupsd", "WebInterface", "default")
        out["browsing"] = s.val("cupsd", "Browsing", "default")
        out["log_level"] = s.val("cupsd", "LogLevel", "warn (default)")
    if s.tree("files") is not None:
        out["system_group"] = s.val("files", "SystemGroup", "default")
        out["file_device"] = s.val("files", "FileDevice", "No (default)")
    if s.tree("printers") is not None:
        out["queues"] = len(s.printers())
    if s.tree("browsed") is not None:
        out["browsed_protocols"] = s.val("browsed", "BrowseRemoteProtocols", "default (dnssd cups)")
    return out


def audit_site_checks(s: Site) -> List[Tuple[str, Any]]:
    return [
        ("listen", check_listen), ("server", check_server_misc), ("locations", check_locations),
        ("policies", check_policies), ("auth_tls", check_auth_tls), ("browse", check_browsing_cupsd),
        ("jobs", check_jobs_logging), ("misplaced", check_misplaced), ("files", check_files_conf),
        ("keychain", check_keychain), ("logs", check_logs_on_disk), ("printers", check_printers),
        ("subscriptions", check_subscriptions), ("client", check_client), ("browsed", check_browsed),
        ("snmp", check_snmp), ("hygiene", check_hygiene), ("perms", check_perms),
    ]
