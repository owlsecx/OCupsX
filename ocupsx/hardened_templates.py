from __future__ import annotations

from typing import Dict, Tuple

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "cupsd": ("cupsd.conf", """# ── OCupsX hardened baseline — cupsd.conf (CUPS 2.3+ workstation / local spooler) ──
LogLevel warn
AccessLogLevel actions
MaxLogSize 1m
ServerTokens ProductOnly
HostNameLookups Off

# Local-only listeners. For a print server add "Listen <mgmt-ip>:631" and
# keep every Location below restricted.
Listen localhost:631
Listen /run/cups/cups.sock

WebInterface No
Browsing No
BrowseLocalProtocols none
DefaultShared No

DefaultAuthType Basic
DefaultEncryption Required
SSLOptions MinTLS1.2 DenyCBC

PreserveJobFiles No
PreserveJobHistory 1d
MaxJobs 500
MaxJobsPerUser 50
LimitRequestBody 100m
Timeout 300
DefaultPolicy default

<Location />
  Order allow,deny
</Location>
<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
</Location>
# /admin/conf and /admin/log inherit the /admin rules (longest-prefix match).

<Policy default>
  JobPrivateAccess default
  JobPrivateValues default
  SubscriptionPrivateAccess default
  SubscriptionPrivateValues default
  <Limit Create-Job Print-Job Print-URI Validate-Job>
    Order deny,allow
  </Limit>
  <Limit Send-Document Send-URI Hold-Job Release-Job Restart-Job Purge-Jobs Set-Job-Attributes Create-Job-Subscription Renew-Subscription Cancel-Subscription Get-Notifications Reprocess-Job Cancel-Current-Job Suspend-Current-Job Resume-Job Cancel-My-Jobs Close-Job CUPS-Move-Job CUPS-Get-Document>
    Require user @OWNER @SYSTEM
    Order deny,allow
  </Limit>
  <Limit CUPS-Add-Modify-Printer CUPS-Delete-Printer CUPS-Add-Modify-Class CUPS-Delete-Class CUPS-Set-Default CUPS-Get-Devices>
    AuthType Default
    Require user @SYSTEM
    Order deny,allow
  </Limit>
  <Limit Pause-Printer Resume-Printer Enable-Printer Disable-Printer Pause-Printer-After-Current-Job Hold-New-Jobs Release-Held-New-Jobs Deactivate-Printer Activate-Printer Restart-Printer Shutdown-Printer Startup-Printer Promote-Job Schedule-Job-After Cancel-Jobs CUPS-Accept-Jobs CUPS-Reject-Jobs>
    AuthType Default
    Require user @SYSTEM
    Order deny,allow
  </Limit>
  <Limit Cancel-Job CUPS-Authenticate-Job>
    Require user @OWNER @SYSTEM
    Order deny,allow
  </Limit>
  <Limit All>
    Order deny,allow
  </Limit>
</Policy>
"""),
    "files": ("cups-files.conf", """# ── OCupsX hardened baseline — cups-files.conf ──
SystemGroup lpadmin
FileDevice No
RemoteRoot remroot
Sandboxing strict
FatalErrors config
ConfigFilePerm 0640
LogFilePerm 0640
RequestRoot /var/spool/cups
TempDir /var/spool/cups/tmp
ServerBin /usr/lib/cups
ServerKeychain /etc/cups/ssl
AccessLog /var/log/cups/access_log
ErrorLog /var/log/cups/error_log
PageLog /var/log/cups/page_log
"""),
    "client": ("client.conf", """# ── OCupsX hardened baseline — client.conf ──
ServerName /run/cups/cups.sock
Encryption Required
ValidateCerts Yes
AllowAnyRoot No
AllowExpiredCerts No
TrustOnFirstUse No
SSLOptions MinTLS1.2
"""),
    "browsed": ("cups-browsed.conf", """# ── OCupsX hardened baseline — cups-browsed.conf (CVE-2024-47176 mitigation) ──
BrowseRemoteProtocols none
BrowseLocalProtocols none
BrowseProtocols none
BrowseOrder allow,deny
BrowseAllow 127.0.0.1
CreateIPPPrinterQueues No
NewIPPPrinterQueuesShared No
DebugLogging none
# Also: systemctl disable --now cups-browsed  and block UDP/631 inbound.
"""),
    "printers": ("printers.conf", """# ── OCupsX hardened example — printers.conf (managed by cupsd; chmod 0600 root:lp) ──
<DefaultPrinter office>
  Info Office MFP
  DeviceURI ipps://mfp01.corp.example:631/ipp/print
  State Idle
  Accepting Yes
  Shared No
  AuthInfoRequired username,password
  AllowUser @printusers
  OpPolicy default
  ErrorPolicy stop-printer
</DefaultPrinter>
"""),
}


def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("cupsd", "files", "client", "browsed", "printers"))
