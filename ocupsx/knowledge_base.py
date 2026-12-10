from __future__ import annotations

from typing import Dict, List, Set

CUPSD_KEYS: Set[str] = {k.lower() for k in """
AccessLogLevel AutoPurgeJobs BrowseDNSSDSubTypes BrowseLocalProtocols BrowseWebIF Browsing Classification
ClassifyOverride DefaultAuthType DefaultEncryption DefaultLanguage DefaultPaperSize DefaultPolicy DefaultShared
DirtyCleanInterval DNSSDHostName ErrorPolicy FilterLimit FilterNice GSSServiceName HostNameLookups
IdleExitTimeout JobKillDelay JobRetryInterval JobRetryLimit KeepAlive KeepAliveTimeout LimitRequestBody Listen
ListenBackLog LogDebugHistory LogLevel LogTimeFormat MaxClients MaxClientsPerHost MaxCopies MaxHoldTime MaxJobs
MaxJobsPerPrinter MaxJobsPerUser MaxJobTime MaxLogSize MaxSubscriptions MaxSubscriptionsPerJob
MaxSubscriptionsPerPrinter MaxSubscriptionsPerUser MultipleOperationTimeout PageLogFormat PassEnv PeerCred Port
PreserveJobFiles PreserveJobHistory ReloadTimeout RIPCache ServerAdmin ServerAlias ServerName ServerTokens SetEnv
SSLListen SSLOptions SSLPort StrictConformance Timeout WebInterface BrowseAllow BrowseDeny BrowseOrder
BrowseAddress BrowseProtocols BrowseRemoteProtocols BrowsePoll BrowseInterval BrowseTimeout BrowseShortNames
ImplicitClasses DefaultPrinter MaxActiveJobs JobFiles
Order Allow Deny AuthType Require Encryption Satisfy JobPrivateAccess JobPrivateValues
SubscriptionPrivateAccess SubscriptionPrivateValues AuthClass AuthGroupName
""".split()}


FILES_KEYS: Set[str] = {k.lower() for k in """
AccessLog ConfigFilePerm CreateSelfSignedCerts DataDir DocumentRoot ErrorLog FatalErrors FileDevice FontPath
Group LogFilePerm PageLog Printcap PrintcapFormat PrintcapGUI RemoteRoot RequestRoot Sandboxing ServerBin
ServerKeychain ServerRoot StateDir SyncOnClose SystemGroup TempDir User CacheDir LPDConfigFile SMBConfigFile
""".split()}


CLIENT_KEYS: Set[str] = {k.lower() for k in """
AllowAnyRoot AllowExpiredCerts DigestOptions Encryption GSSServiceName ServerName SSLOptions TrustOnFirstUse
User UserAgentTokens ValidateCerts
""".split()}


BROWSED_KEYS: Set[str] = {k.lower() for k in """
BrowseRemoteProtocols BrowseLocalProtocols BrowseProtocols BrowseAllow BrowseDeny BrowseOrder BrowsePoll
BrowseFilter BrowseInterval BrowseTimeout CreateIPPPrinterQueues CreateRemoteRawPrinterQueues
CreateRemoteCUPSPrinterQueues LocalQueueNamingRemoteCUPS LocalQueueNamingIPPPrinter DebugLogging AutoShutdown
AutoShutdownTimeout AutoShutdownOn DomainSocket OnlyUnsupportedByCUPS IPBasedDeviceURIs
KeepGeneratedQueuesOnShutdown NewIPPPrinterQueuesShared UseCUPSGeneratedPPDs HttpLocalTimeout
HttpRemoteTimeout HttpMaxRetries DNSSDBasedDeviceURIs CacheDir LogDir BrowseIgnore AllowResharingRemoteCUPSPrinters
NewBrowsePollQueuesShared DebugLogFileSize UpdateCUPSQueuesMaxPerCall PauseBetweenCUPSQueueUpdates
LocalQueueNamingIPPPrinterUseQueueName FrequentNetifUpdate ClusterLocalQueue Cluster LoadBalancing
DefaultOptions BrowseMaxQueues
""".split()}


SNMP_KEYS: Set[str] = {k.lower() for k in "Address Community DebugLevel DeviceURI HostNameLookups MaxRunTime".split()}


_KEYSETS: Dict[str, Set[str]] = {"cupsd": CUPSD_KEYS, "files": FILES_KEYS, "client": CLIENT_KEYS,
                                 "browsed": BROWSED_KEYS, "snmp": SNMP_KEYS}


_MOVED_TO_FILES: Set[str] = {k.lower() for k in """
AccessLog ConfigFilePerm CreateSelfSignedCerts DataDir DocumentRoot ErrorLog FatalErrors FileDevice FontPath
Group LogFilePerm PageLog Printcap PrintcapFormat PrintcapGUI RemoteRoot RequestRoot Sandboxing ServerBin
ServerKeychain ServerRoot StateDir SystemGroup TempDir User
""".split()}


ADMIN_OPS: Set[str] = {k.lower() for k in """
CUPS-Add-Modify-Printer CUPS-Delete-Printer CUPS-Add-Modify-Class CUPS-Delete-Class CUPS-Set-Default
CUPS-Get-Devices Pause-Printer Resume-Printer Enable-Printer Disable-Printer Pause-Printer-After-Current-Job
Hold-New-Jobs Release-Held-New-Jobs Deactivate-Printer Activate-Printer Restart-Printer Shutdown-Printer
Startup-Printer Promote-Job Schedule-Job-After Cancel-Jobs CUPS-Accept-Jobs CUPS-Reject-Jobs Set-Printer-Attributes
CUPS-Create-Local-Printer
""".split()}


JOB_OPS: Set[str] = {k.lower() for k in """
Send-Document Send-URI Hold-Job Release-Job Restart-Job Purge-Jobs Set-Job-Attributes Create-Job-Subscription
Renew-Subscription Cancel-Subscription Get-Notifications Reprocess-Job Cancel-Current-Job Suspend-Current-Job
Resume-Job Cancel-My-Jobs Close-Job CUPS-Move-Job CUPS-Get-Document Cancel-Job
""".split()}


_OWNER_SENSITIVE_OPS: Set[str] = {"cancel-job", "hold-job", "cups-move-job", "cups-get-document",
                                  "set-job-attributes", "restart-job", "release-job"}


_BROAD_GROUPS: Set[str] = {"users", "staff", "everyone", "domain users", "nogroup", "nobody", "other",
                           "plugdev", "audio", "video", "lp", "sambashare", "netdev"}


_LOADER_ENV: Set[str] = {"ld_preload", "ld_library_path", "ld_audit", "path", "pythonpath", "perl5lib",
                         "perl5opt", "rubyopt", "node_options", "dyld_insert_libraries", "dyld_library_path",
                         "bash_env", "env", "gconv_path", "lua_path"}


_PLAIN_BACKENDS: Set[str] = {"ipp", "http", "socket", "lpd", "smb", "beh", "dnssd", "mdns"}


_TLS_BACKENDS: Set[str] = {"ipps", "https"}


_LOCAL_BACKENDS: Set[str] = {"usb", "parallel", "serial", "hp", "hpfax", "cups-pdf", "implicitclass",
                             "driverless", "ippusbxd", "dnssd", "mdns", "lpd", "ipp", "ipps", "http", "https",
                             "socket", "smb", "beh", "file", "pipe", "snmp", "bjnp", "epsonfax", "cnijbe2"}


_DANGEROUS_BACKENDS: Set[str] = {"pipe", "beh", "cups-x2go", "tea4cups", "exec", "command"}


_TRUE  = {"yes", "on", "true", "1", "enabled", "enable"}


_FALSE = {"no", "off", "false", "0", "disabled", "disable", "none"}


_DEMO_SECRETS: List[str] = [
    "Pr1ntP@ss2026", "S3cretIPP-Adm1n", "s3cr3t-community-x", "smbPw!Corp77",
]
