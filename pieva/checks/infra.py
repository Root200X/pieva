"""Infrastructure protocol checks: DNS, SNMP, FTP, SMTP, cleartext, NFS, VNC, IPMI, NTP ..."""
from __future__ import annotations

import os
import re

from .base import Check, issue, register

DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data")


def nc_probe(ctx, lines, port=None, wait=1):
    """Send protocol lines via netcat with small delays and return the Step."""
    port = port or ctx.port
    parts = [f"sleep {wait}"]
    for ln in lines:
        parts.append(f"printf '{ln}\\r\\n'")
        parts.append("sleep 1")
    script = "(" + "; ".join(parts) + f") | timeout 20 nc -nv -w 6 {ctx.ip} {port}"
    return ctx.sh(script, timeout=30)


VERSION_RE = r"\d+\.\d+"

# ----------------------------------------------------------------------------- DNS
DNS_RECURSION = issue(
    "dns_recursion", "DNS Server Recursive Query Enabled (Open Resolver)", "Medium", 5.3,
    "The DNS server performs recursive lookups for arbitrary clients. Open resolvers are abused for DNS "
    "amplification DDoS and cache poisoning.",
    "Disable recursion or restrict it to internal client networks (allow-recursion { trusted; }).")
DNS_VERSION = issue(
    "dns_version", "DNS Server Version Disclosure (version.bind)", "Low", 3.7,
    "The DNS server returns its software version for CHAOS TXT version.bind queries.",
    "Hide the version string (BIND: version \"not disclosed\"; Windows: not applicable).")
DNS_AXFR = issue(
    "dns_axfr", "DNS Zone Transfer (AXFR) Allowed", "High", 7.5,
    "The DNS server allows zone transfers to arbitrary clients, disclosing every record in the zone.",
    "Restrict AXFR to authorised secondary name servers (allow-transfer).")


@register
class DNSCheck(Check):
    name = "dns"
    title = "DNS: open recursion, version.bind, zone transfer"
    proto = "udp"
    ports = (53,)
    services = ("domain",)
    tools = ("dig",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.run(f"dig @{svc.host} -p {svc.port} www.example.com A +recurse +time=3 +tries=1").output
        r.tested(DNS_RECURSION, r"status: REFUSED", r"recursion requested but not available")
        if re.search(r"no servers could be reached|connection timed out", out):
            r.status = r.status.NA
            return ctx.note("No DNS response")
        flags = re.search(r";; flags:([^;]+);", out)
        answers = re.search(r"ANSWER:\s*(\d+)", out)
        if flags and " ra" in flags.group(1) and answers and int(answers.group(1)) > 0 and "NOERROR" in out:
            r.add(DNS_RECURSION, r"(;; flags:.* ra|ANSWER: [1-9]|www\.example\.com\.\s+\d+\s+IN\s+A)")
        o2 = ctx.run(f"dig @{svc.host} -p {svc.port} version.bind CHAOS TXT +time=3 +tries=1").output
        r.tested(DNS_VERSION, r"status: (REFUSED|NOTIMP|SERVFAIL)", r"ANSWER: 0")
        ver = re.search(r'version\.bind\.\s+\d+\s+CH\s+TXT\s+"([^"]+)"', o2, re.I)
        if ver and not re.search(r"(refused|none|unknown|not)", ver.group(1), re.I):
            r.add(DNS_VERSION, r"version\.bind\.\s+\d+\s+CH\s+TXT", detail=ver.group(1))
        if ctx.settings.domain:
            o3 = ctx.run(f"dig @{svc.host} -p {svc.port} AXFR {ctx.settings.domain} +time=5 +tries=1").output
            r.tested(DNS_AXFR, r"(Transfer failed|XFR size: 0|REFUSED|communications error)")
            if len(re.findall(r"\sIN\s+SOA\s", o3)) >= 2 and "Transfer failed" not in o3:
                n = len(re.findall(r"\sIN\s", o3))
                r.add(DNS_AXFR, r"\sIN\s+SOA\s", detail=f"{n} records transferred for {ctx.settings.domain}")


# ----------------------------------------------------------------------------- SNMP
SNMP_DEFAULT = issue(
    "snmp_default", "SNMP Agent Default / Weak Community String", "High", 7.5,
    "The SNMP agent accepts a default or easily guessed community string, disclosing system configuration, "
    "interfaces, routes, processes and possibly allowing configuration changes (if read-write).",
    "Change community strings to long random values, use SNMPv3 with authPriv, and restrict SNMP by ACL.")


@register
class SNMPCheck(Check):
    name = "snmp"
    title = "SNMP default / weak community strings"
    proto = "udp"
    ports = (161,)
    services = ("snmp",)

    def run(self, ctx, svc):
        r = ctx.result
        wl = ctx.settings.snmp_communities or os.path.join(DATA, "snmp_communities.txt")
        found = []
        if ctx.tool("onesixtyone"):
            out = ctx.run(f"onesixtyone -c {wl} -w 200 {svc.host}", timeout=60).output
            r.tested(SNMP_DEFAULT, r"^Scanning \d+ hosts")
            found = re.findall(r"^\S+\s+\[([^\]]+)\]\s+(.*)$", out, re.M)
        elif ctx.tool("nmap"):
            out = ctx.nmap(f"--script snmp-brute --script-args snmp-brute.communitiesdb={wl}").output
            r.tested(SNMP_DEFAULT, r"snmp-brute")
            found = [(c, "") for c in re.findall(r"^\|\s+(\S+) - Valid credentials", out, re.M)]
        else:
            return ctx.fail("onesixtyone / nmap not installed")
        if found:
            comm = found[0][0]
            r.add(SNMP_DEFAULT, r"\[[^\]]+\]|Valid credentials", detail=", ".join(c for c, _ in found))
            if ctx.tool("snmpwalk"):
                ctx.run(f"snmpwalk -v2c -c {comm} -t 3 -r 1 {svc.host} 1.3.6.1.2.1.1", timeout=30)
        elif not svc.name:
            r.status = r.status.NA
            ctx.note("No SNMP response with tested community strings")


# ----------------------------------------------------------------------------- FTP
FTP_ANON = issue(
    "ftp_anon", "Anonymous FTP Login Allowed", "Medium", 5.3,
    "The FTP server allows anonymous login, potentially exposing files and, if writable, allowing upload of "
    "malicious content.",
    "Disable anonymous access (anonymous_enable=NO) unless strictly required, and never allow anonymous write.")
FTP_ANON_WRITE = issue(
    "ftp_anon_write", "Anonymous FTP Write Access", "High", 8.2,
    "Anonymous users can write to the FTP server, allowing malware hosting or tampering with content.",
    "Remove write permissions for anonymous users and disable anonymous login.")
FTP_CLEAR = issue(
    "ftp_cleartext", "FTP Service Allows Cleartext Authentication", "Medium", 4.8,
    "The FTP service does not support or enforce TLS (AUTH TLS), so credentials and data are transmitted in "
    "cleartext.",
    "Replace FTP with SFTP/FTPS and require TLS for both control and data channels.")
BANNER_DISCLOSURE = issue(
    "banner_version", "Service Banner Version Disclosure", "Low", 2.6,
    "The service banner discloses the software name and version, which helps attackers identify applicable "
    "exploits.",
    "Configure the service to display a generic banner and keep the software up to date.")


@register
class FTPCheck(Check):
    name = "ftp"
    title = "FTP anonymous login, write access, cleartext"
    ports = (21,)
    services = ("ftp",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("-sV --script ftp-anon,ftp-syst").output
        r.tested(FTP_ANON, r"(Login incorrect|/tcp\s+open\s+\S*ftp)")
        if re.search(r"Anonymous FTP login allowed", out):
            r.add(FTP_ANON, r"Anonymous FTP login allowed")
            if re.search(r"^\|.*[d-]rwx.{4}w", out, re.M) or re.search(r"\[NSE: writeable\]", out):
                r.add(FTP_ANON_WRITE, r"(\[NSE: writeable\]|[d-]rwx.{4}w)")
        if ctx.tool("nc"):
            o2 = nc_probe(ctx, ["AUTH TLS", "QUIT"]).output
            r.tested(FTP_CLEAR, r"^234\b")
            r.tested(BANNER_DISCLOSURE, r"^220[- ]")
            if re.search(r"^(500|502|504|530|534)\b", o2, re.M):
                r.add(FTP_CLEAR, r"^(500|502|504|530|534)\b")
            ban = re.search(r"^220[- ](.*)$", o2, re.M)
            if ban and re.search(VERSION_RE, ban.group(1)):
                r.add(BANNER_DISCLOSURE, r"^220[- ]", detail=ban.group(1).strip())


# ----------------------------------------------------------------------------- SMTP
SMTP_RELAY = issue(
    "smtp_relay", "SMTP Open Mail Relay", "High", 7.5,
    "The mail server relays mail for arbitrary senders/recipients, enabling spam and phishing from your domain.",
    "Restrict relaying to authenticated users and internal networks only.")
SMTP_VRFY = issue(
    "smtp_vrfy", "SMTP VRFY/EXPN Commands Enabled (User Enumeration)", "Low", 5.3,
    "The mail server responds to VRFY/EXPN, allowing attackers to enumerate valid mailboxes.",
    "Disable VRFY and EXPN (Postfix: disable_vrfy_command = yes).")
SMTP_NOTLS = issue(
    "smtp_notls", "SMTP Service Does Not Support STARTTLS", "Medium", 4.8,
    "The mail server does not advertise STARTTLS, so mail and SMTP AUTH credentials travel in cleartext.",
    "Enable STARTTLS with a trusted certificate and require it for authentication.")
SMTP_AUTH_CLEAR = issue(
    "smtp_auth_clear", "SMTP AUTH PLAIN/LOGIN Offered Before STARTTLS", "Medium", 5.9,
    "The server offers PLAIN/LOGIN authentication over an unencrypted session.",
    "Only advertise AUTH after STARTTLS (smtpd_tls_auth_only = yes).")


@register
class SMTPCheck(Check):
    name = "smtp"
    title = "SMTP open relay, VRFY/EXPN, STARTTLS, banner"
    ports = (25, 587, 2525)
    services = ("smtp", "submission")

    def run(self, ctx, svc):
        r = ctx.result
        if ctx.tool("nc"):
            o = nc_probe(ctx, ["EHLO pieva.local", "VRFY root", "EXPN root", "QUIT"], wait=2).output
            r.tested(SMTP_NOTLS, r"^250[- ]STARTTLS")
            r.tested(SMTP_VRFY, r"^(502|550|500|252 2\.\d\.\d Cannot)")
            r.tested(SMTP_AUTH_CLEAR, r"^250[- ]STARTTLS")
            r.tested(BANNER_DISCLOSURE, r"^220[- ]")
            if not re.search(r"^220", o, re.M):
                return ctx.fail("No SMTP greeting")
            if not re.search(r"^250[- ]STARTTLS", o, re.M):
                r.add(SMTP_NOTLS, r"^250[- ]")
            if re.search(r"^250[- ]AUTH.*\b(PLAIN|LOGIN)\b", o, re.M):
                r.add(SMTP_AUTH_CLEAR, r"^250[- ]AUTH")
            if re.search(r"^(250|251|252)[ -](2\.\d\.\d\s+)?\S*(root|<)", o, re.M):
                r.add(SMTP_VRFY, r"^(250|251|252)\s")
            ban = re.search(r"^220[- ](.*)$", o, re.M)
            if ban and re.search(r"(\d+\.\d+|Postfix|Exim|Sendmail|Microsoft ESMTP|Exchange)", ban.group(1)):
                r.add(BANNER_DISCLOSURE, r"^220[- ]", detail=ban.group(1).strip())
        if ctx.tool("nmap"):
            o2 = ctx.nmap("--script smtp-open-relay,smtp-ntlm-info", timeout=180).output
            r.tested(SMTP_RELAY, r"(doesn't seem to be an open relay|smtp-open-relay)")
            if re.search(r"Server is an open relay", o2):
                r.add(SMTP_RELAY, r"(Server is an open relay|MAIL FROM|RCPT TO)")
            dom = re.search(r"DNS_Domain_Name:\s*(\S+)", o2)
            if dom:
                from .windows import NTLM_INFO
                r.add(NTLM_INFO, r"(DNS_Domain_Name|NetBIOS_)", detail=f"Domain {dom.group(1)}")


# ----------------------------------------------------------------------------- Cleartext
TELNET = issue(
    "telnet", "Unencrypted Telnet Service", "Medium", 6.5,
    "A Telnet service is running. Telnet sends credentials and session data in cleartext and is a common "
    "brute-force target.",
    "Disable Telnet and use SSH instead.")
RSERVICES = issue(
    "rservices", "Legacy r-services (rlogin/rsh/rexec) Enabled", "High", 7.5,
    "Legacy BSD r-services are exposed. They use cleartext and host-based trust that is trivially spoofed.",
    "Disable rlogin, rsh and rexec and use SSH.")
MAIL_CLEAR = issue(
    "mail_cleartext", "Cleartext POP3/IMAP Service Without STARTTLS", "Medium", 4.8,
    "The mailbox service does not offer STARTTLS/STLS, so user credentials and mail content are sent in cleartext.",
    "Enable STARTTLS/STLS, disable plaintext logins without TLS, or use only IMAPS (993) / POP3S (995).")
MAIL_PLAINLOGIN = issue(
    "mail_plain_login", "POP3/IMAP Allows Plaintext Login Before STARTTLS", "Low", 3.7,
    "The service supports STARTTLS but still allows authentication before TLS is negotiated.",
    "Set disable_plaintext_auth = yes (Dovecot) or equivalent.", manual=True)


@register
class CleartextCheck(Check):
    name = "cleartext"
    title = "Cleartext services: Telnet, POP3, IMAP, rlogin/rsh/rexec"
    ports = (23, 110, 143, 512, 513, 514, 2323)
    services = ("telnet", "pop3", "imap", "exec", "login", "shell")
    tools = ("nmap",)

    def match(self, svc, settings):
        if svc.proto != "tcp" or svc.is_tls:
            return False
        if svc.name in self.services:
            return True
        return svc.port in self.ports and svc.name in ("", "telnet", "pop3", "imap", "exec", "login", "shell", "tcpwrapped")

    def run(self, ctx, svc):
        r = ctx.result
        port = svc.port
        kind = svc.name or {23: "telnet", 2323: "telnet", 110: "pop3", 143: "imap", 512: "exec", 513: "login", 514: "shell"}.get(port, "")
        if kind == "telnet":
            out = ctx.nmap("-sV --script banner,telnet-encryption").output
            if re.search(r"/tcp\s+open", out):
                r.add(TELNET, r"/tcp\s+open")
        elif kind in ("exec", "login", "shell"):
            out = ctx.nmap("-sV").output
            if re.search(r"/tcp\s+open\s+(exec|login|shell|rlogin|rsh)", out):
                r.add(RSERVICES, r"/tcp\s+open")
        elif kind in ("pop3", "imap"):
            script = "pop3-capabilities" if kind == "pop3" else "imap-capabilities"
            out = ctx.nmap(f"-sV --script {script},banner").output
            r.tested(MAIL_CLEAR, r"(STLS|STARTTLS)")
            caps = re.search(rf"{script}:\s*(.+)", out)
            capstr = caps.group(1) if caps else ""
            if caps and not re.search(r"STLS|STARTTLS", capstr):
                r.add(MAIL_CLEAR, rf"{script}:")
            elif caps and kind == "imap" and "LOGINDISABLED" not in capstr:
                r.add(MAIL_PLAINLOGIN, rf"{script}:")
            ban = re.search(r"/tcp\s+open\s+\S+\s+(.+)$", out, re.M)
            if ban and re.search(VERSION_RE, ban.group(1)):
                r.add(BANNER_DISCLOSURE, r"/tcp\s+open", detail=ban.group(1).strip())
        else:
            r.status = r.status.NA


# ----------------------------------------------------------------------------- NFS / RPCbind
NFS_WORLD = issue(
    "nfs_world", "NFS Share Exported to Everyone", "High", 7.5,
    "One or more NFS exports are accessible to any host (*), allowing unauthenticated users to mount and read "
    "or modify files (and often escalate privileges via root_squash misconfiguration).",
    "Restrict exports to specific client IPs, enable root_squash, and use NFSv4 with Kerberos (sec=krb5p).")
NFS_EXPORTS = issue(
    "nfs_exports", "NFS Export List Disclosure", "Low", 5.3,
    "The NFS server discloses its export list to unauthenticated clients.",
    "Restrict mountd/rpcbind access to authorised clients with firewall rules.", manual=True)
RPCBIND = issue(
    "rpcbind", "RPC Portmapper (rpcbind) Information Disclosure", "Low", 5.3,
    "The portmapper lists registered RPC services and ports to unauthenticated users and can be abused for "
    "UDP amplification.",
    "Block TCP/UDP 111 from untrusted networks or disable rpcbind if not needed.")


@register
class NFSCheck(Check):
    name = "nfs"
    title = "NFS world-readable exports"
    ports = (2049,)
    services = ("nfs",)

    def run(self, ctx, svc):
        r = ctx.result
        if ctx.tool("showmount"):
            out = ctx.run(f"showmount -e {svc.host}", timeout=30).output
            r.tested(NFS_WORLD, r"^Export list for", r"^/\S*\s+[^*\s]")
            exports = re.findall(r"^(/\S*)\s+(.+)$", out, re.M)
        else:
            out = ctx.run(f"nmap -Pn -n -p 111,2049 --script nfs-showmount {svc.host}", timeout=120).output
            r.tested(NFS_WORLD, r"nfs-showmount")
            exports = re.findall(r"^\|\s+(/\S*)\s+(.+)$", out, re.M)
        if not exports:
            return
        world = [p for p, c in exports if re.search(r"(\*|everyone|0\.0\.0\.0/0)", c)]
        if world:
            r.add(NFS_WORLD, *[rf"^\|?\s*{re.escape(p)}\s" for p in world], detail=", ".join(world))
        else:
            r.add(NFS_EXPORTS, r"^\|?\s*/", detail=", ".join(f"{p} ({c.strip()})" for p, c in exports))


@register
class RPCBindCheck(Check):
    name = "rpcbind"
    title = "RPC portmapper information disclosure"
    ports = (111,)
    services = ("rpcbind",)

    def run(self, ctx, svc):
        r = ctx.result
        if ctx.tool("rpcinfo"):
            out = ctx.run(f"rpcinfo -p {svc.host}", timeout=30).output
            progs = re.findall(r"^\s*\d+\s+\d+\s+(tcp|udp)\s+\d+\s+(\S+)", out, re.M)
        else:
            out = ctx.nmap("--script rpcinfo").output
            progs = re.findall(r"^\|\s+\d+\s+\S+\s+\d+/(tcp|udp)\s+(\S+)", out, re.M)
        if progs:
            r.add(RPCBIND, r"(portmapper|rpcbind|mountd|nfs|nlockmgr|status)",
                  detail=", ".join(sorted({p for _, p in progs})))


# ----------------------------------------------------------------------------- VNC / X11
VNC_NOAUTH = issue(
    "vnc_noauth", "VNC Server Without Authentication", "Critical", 9.8,
    "The VNC server allows connections with security type 'None', giving full remote desktop control without "
    "credentials.",
    "Enable VNC authentication with a strong password, tunnel VNC over SSH/VPN and restrict access.")
VNC_EXPOSED = issue(
    "vnc_exposed", "VNC Service Exposed (Weak DES-based Authentication)", "Medium", 5.3,
    "A VNC server is reachable. Classic VNC authentication uses 8-character DES challenge/response and is "
    "susceptible to brute force and interception.",
    "Restrict VNC to management networks, tunnel through SSH/VPN, and use strong passwords.", manual=True)
X11_OPEN = issue(
    "x11_open", "X11 Server Accepts Unauthenticated Connections", "Critical", 9.8,
    "The X server allows any client to connect (xhost +), enabling keystroke logging, screenshots and command "
    "injection into the user's session.",
    "Disable TCP listening for X (-nolisten tcp) and remove 'xhost +' access control exceptions.")


@register
class VNCCheck(Check):
    name = "vnc"
    title = "VNC no-auth / auth bypass"
    ports = (5900, 5901, 5902, 5800)
    services = ("vnc",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("-sV --script vnc-info,realvnc-auth-bypass").output
        r.tested(VNC_NOAUTH, r"VNC Authentication \(2\)", r"Security types:")
        if re.search(r"Security types:[\s\S]{0,300}?\bNone \(1\)", out) or re.search(r"State: VULNERABLE", out):
            r.add(VNC_NOAUTH, r"(None \(1\)|State: VULNERABLE)")
        elif re.search(r"vnc-info:", out):
            r.add(VNC_EXPOSED, r"(VNC Authentication \(2\)|Protocol version)")


@register
class X11Check(Check):
    name = "x11"
    title = "X11 open access"
    ports = (6000, 6001)
    services = ("X11",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        out = ctx.nmap("--script x11-access").output
        ctx.result.tested(X11_OPEN, r"(x11-access|/tcp\s+open)")
        if re.search(r"X server access is granted", out):
            ctx.result.add(X11_OPEN, r"X server access is granted")


# ----------------------------------------------------------------------------- IPMI / NTP / TFTP / SIP
IPMI_ZERO = issue(
    "ipmi_cipher0", "IPMI 2.0 Cipher Suite Zero Authentication Bypass", "High", 8.8,
    "The BMC accepts IPMI cipher suite 0, allowing authentication with any password for a valid user.",
    "Disable cipher 0 on the BMC, update firmware, and isolate BMC interfaces on a management VLAN.")
IPMI_RAKP = issue(
    "ipmi_rakp", "IPMI 2.0 RAKP Remote Password Hash Retrieval", "Medium", 6.5,
    "IPMI 2.0 RAKP lets an unauthenticated attacker retrieve a salted password hash for any valid BMC user and "
    "crack it offline.",
    "Restrict UDP/623 to a dedicated management network and use long, random BMC passwords.")
NTP_MONLIST = issue(
    "ntp_monlist", "NTP monlist Command Enabled (DDoS Amplification)", "Medium", 5.3,
    "The NTP server answers mode 7 monlist requests, which can be abused for large DDoS amplification and "
    "discloses recent client IPs.",
    "Upgrade ntpd to 4.2.7p26+ or add 'disable monitor' / 'restrict default noquery'.")
NTP_INFO = issue(
    "ntp_info", "NTP Mode 6 Query Information Disclosure", "Low", 3.7,
    "The NTP server responds to mode 6 (readvar) queries, disclosing its version, OS and configuration.",
    "Add 'restrict default noquery' to ntp.conf.")
TFTP_OPEN = issue(
    "tftp_open", "TFTP Server Allows Unauthenticated File Retrieval", "Medium", 5.3,
    "Files can be downloaded from the TFTP service without authentication; these often include device "
    "configurations or boot images with credentials.",
    "Disable TFTP if unused or restrict it to the hosts that need it.")
SIP_INFO = issue(
    "sip_info", "SIP Service Information Disclosure", "Low", 5.3,
    "The SIP service discloses its User-Agent/Server software and supported methods, assisting enumeration of "
    "extensions and toll fraud attacks.",
    "Hide the User-Agent/Server header and restrict SIP to trusted trunks/networks.")


@register
class IPMICheck(Check):
    name = "ipmi"
    title = "IPMI cipher zero, RAKP hash disclosure"
    proto = "udp"
    ports = (623,)
    services = ("asf-rmcp", "ipmi")
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("--script ipmi-version,ipmi-cipher-zero").output
        r.tested(IPMI_ZERO, r"ipmi-cipher-zero")
        if not re.search(r"ipmi-version:", out):
            if not svc.name:
                r.status = r.status.NA
            return
        if re.search(r"State: VULNERABLE", out):
            r.add(IPMI_ZERO, r"State: VULNERABLE")
        if re.search(r"Version:\s*\n?\|?\s*IPMI-2\.0|IPMI-2\.0", out):
            r.add(IPMI_RAKP, r"IPMI-2\.0")


@register
class NTPCheck(Check):
    name = "ntp"
    title = "NTP monlist amplification, mode 6 info"
    proto = "udp"
    ports = (123,)
    services = ("ntp",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("--script ntp-info,ntp-monlist").output
        r.tested(NTP_MONLIST, r"ntp-info:")
        if re.search(r"ntp-monlist:\s*\n\|", out):
            r.add(NTP_MONLIST, r"ntp-monlist:")
        if re.search(r"ntp-info:\s*\n(\|.*\n)*?\|\s+(version|system|processor):", out):
            r.add(NTP_INFO, r"\|\s+(version|system|processor):")
        if not re.search(r"ntp-(info|monlist):", out) and not svc.name:
            r.status = r.status.NA


@register
class TFTPCheck(Check):
    name = "tftp"
    title = "TFTP unauthenticated file retrieval"
    proto = "udp"
    ports = (69,)
    services = ("tftp",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("--script tftp-enum", timeout=180).output
        files = re.findall(r"^\|_?\s+(\S+)$", out, re.M)
        if files and "tftp-enum" in out:
            r.add(TFTP_OPEN, r"^\|_?\s+\S+$", detail=", ".join(files[:20]))
        elif not svc.name:
            r.status = r.status.NA


@register
class SIPCheck(Check):
    name = "sip"
    title = "SIP methods / User-Agent disclosure"
    proto = "udp"
    ports = (5060,)
    services = ("sip",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("-sV --script sip-methods").output
        ua = re.search(r"/udp\s+open\S*\s+sip\s+(.+)$", out, re.M)
        if ua and ua.group(1).strip():
            r.add(SIP_INFO, r"(/udp\s+open|sip-methods:)", detail=ua.group(1).strip())
        elif not re.search(r"sip-methods:", out) and not svc.name:
            r.status = r.status.NA


# ----------------------------------------------------------------------------- rsync
RSYNC_LIST = issue(
    "rsync_list", "Rsync Module Listing Without Authentication", "Low", 5.3,
    "The rsync daemon lists its modules to unauthenticated users.",
    "Set 'list = false' on modules and restrict access with 'hosts allow'.")
RSYNC_ANON = issue(
    "rsync_anon", "Anonymous Rsync Module Access", "High", 7.5,
    "One or more rsync modules can be read without authentication, exposing their files.",
    "Require authentication (auth users / secrets file) and restrict with 'hosts allow'.")


@register
class RsyncCheck(Check):
    name = "rsync"
    title = "Rsync anonymous module access"
    ports = (873,)
    services = ("rsync",)
    tools = ("rsync",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.run(f"rsync --contimeout=10 --list-only rsync://{svc.host}:{svc.port}/", timeout=30).output
        mods = [m for m in re.findall(r"^(\S+)(?:\s.*)?$", out, re.M)
                if not m.startswith(("@", "rsync", "[", "Error"))]
        if not mods:
            return
        r.add(RSYNC_LIST, r"^\S+(\s{2,}.*)?$", detail=", ".join(mods))
        for m in mods[:3]:
            o = ctx.run(f"rsync --contimeout=10 --list-only rsync://{svc.host}:{svc.port}/{m}/", timeout=30).output
            r.tested(RSYNC_ANON, r"(auth failed|@ERROR)")
            if re.search(r"^[d-][rwx-]{9}\s", o, re.M) and "auth failed" not in o:
                r.add(RSYNC_ANON, r"^[d-][rwx-]{9}\s", detail=m)
