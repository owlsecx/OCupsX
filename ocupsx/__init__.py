# OCupsX — CUPS Printing-Service Configuration Auditor
# Audits cupsd.conf, cups-files.conf, printers.conf, client.conf,
# cups-browsed.conf, classes.conf, snmp.conf and subscriptions for
# exposure, weak ACLs, remote admin, auth/policy gaps, TLS options,
# insecure DeviceURIs, file-permission issues and the cups-browsed
# remote-'cups' chain (CVE-2024-47176). Maps findings to CWE and
# MITRE ATT&CK with an A+..F grade. Standard library only, offline.

__version__ = "1.0.1"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
