"""Windows / Active Directory service checks."""
from __future__ import annotations

import re

from .base import Check, issue, register

# ----------------------------------------------------------------------------- SMB
SMB_V1 = issue(
    "smb_v1", "SMBv1 Protocol Enabled", "Medium", 5.9,
    "The server supports the legacy SMBv1 protocol, which lacks modern security protections and was the vector "
    "for WannaCry/NotPetya (EternalBlue).",
    "Disable SMBv1 on the server (Set-SmbServerConfiguration -EnableSMB1Protocol $false) and uninstall the feature.")
SMB_SIGNING = issue(
    "smb_signing", "SMB Signing Not Required", "Medium", 5.3,
    "The server does not require SMB message signing, allowing NTLM relay and man-in-the-middle attacks against "
    "SMB sessions.",
    "Enable 'Microsoft network server: Digitally sign communications (always)' via Group Policy on all hosts.")
SMB_NULL = issue(
    "smb_null", "SMB Null Session / Anonymous Share Enumeration", "Medium", 5.3,
    "Shares can be listed without authentication (null session), disclosing information that helps attackers "
    "map the environment.",
    "Set RestrictAnonymous / RestrictNullSessAccess, disable guest access and remove anonymous share permissions.")
SMB_MS17 = issue(
    "smb_ms17_010", "Microsoft SMBv1 Remote Code Execution (MS17-010 / EternalBlue)", "Critical", 9.8,
    "The host is missing MS17-010 and is vulnerable to remote code execution over SMBv1.",
    "Apply MS17-010 immediately and disable SMBv1.")


@register
class SMBCheck(Check):
    name = "smb"
    title = "SMB: SMBv1, signing, null session, MS17-010"
    ports = (445, 139)
    services = ("microsoft-ds", "netbios-ssn")

    def match(self, svc, settings):
        return svc.proto == "tcp" and (svc.port == 445 or (svc.port == 139 and svc.name == "netbios-ssn"))

    def run(self, ctx, svc):
        r = ctx.result
        if ctx.need("nmap"):
            return ctx.fail("nmap not installed")
        out = ctx.nmap("--script smb-protocols,smb2-security-mode,smb-security-mode,smb-vuln-ms17-010").output
        r.tested(SMB_V1, r"^\|\s+dialects:", r"^\|_?\s+[23]:\d:\d\s*$")
        r.tested(SMB_SIGNING, r"signing enabled and required|message_signing: required")
        r.tested(SMB_MS17, r"NOT VULNERABLE")
        if re.search(r"SMBv1", out):
            r.add(SMB_V1, r"SMBv1")
        if re.search(r"signing enabled but not required|message_signing: disabled", out, re.I):
            r.add(SMB_SIGNING, r"(signing enabled but not required|message_signing: disabled)")
        if re.search(r"State: VULNERABLE", out) and "ms17-010" in out.lower():
            r.add(SMB_MS17, r"(State: VULNERABLE|CVE-2017-0143)")
        if ctx.tool("smbclient"):
            o2 = ctx.run(f"smbclient -N -L //{svc.host} -p {svc.port}", timeout=40).output
            r.tested(SMB_NULL, r"NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|ACCOUNT_DISABLED)")
            if re.search(r"^\s*Sharename\s+Type", o2, re.M) and not re.search(r"NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE)", o2):
                shares = re.findall(r"^\s+(\S+)\s+(Disk|IPC|Printer)", o2, re.M)
                r.add(SMB_NULL, r"(Sharename|\s(Disk|IPC|Printer)\b|Anonymous login successful)",
                      detail=", ".join(s for s, _ in shares))


# ----------------------------------------------------------------------------- RPC
RPC_EPM = issue(
    "rpc_epm", "MSRPC Endpoint Mapper Anonymous Enumeration", "Low", 5.3,
    "The RPC endpoint mapper can be queried without authentication, disclosing the RPC interfaces, named pipes "
    "and internal services running on the host.",
    "Restrict TCP/135 to management networks with host and network firewalls.")
RPC_SPOOLER = issue(
    "rpc_spooler", "Print Spooler RPC Interface Exposed (MS-RPRN / PrinterBug)", "Medium", 6.5,
    "The MS-RPRN print system interface is reachable. On domain controllers and servers this enables "
    "authentication coercion (PrinterBug) and, if unpatched, PrintNightmare.",
    "Disable the Print Spooler service on servers that do not need printing, especially domain controllers.",
    manual=True)
RPC_EFSR = issue(
    "rpc_efsr", "MS-EFSR Interface Exposed (PetitPotam Coercion)", "Medium", 6.5,
    "The Encrypting File System Remote protocol is reachable and may allow NTLM authentication coercion "
    "(PetitPotam) that can be relayed to AD CS or other services.",
    "Apply the latest Windows patches, enable EPA on AD CS, block MS-EFSR with RPC filters where not needed.",
    manual=True)


@register
class RPCCheck(Check):
    name = "rpc"
    title = "MSRPC endpoint mapper, Spooler, PetitPotam interfaces"
    ports = (135,)
    services = ("msrpc",)
    tools = ("rpcdump",)

    def match(self, svc, settings):
        return svc.proto == "tcp" and svc.port == 135

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.run(f"rpcdump -port {svc.port} {svc.host}", timeout=90).output
        r.tested(RPC_EPM, r"(rpc_s_access_denied|Received 0 endpoints|Connection refused|access_denied)")
        total = re.search(r"Received (\d+) endpoints", out)
        if not total or int(total.group(1)) == 0:
            if re.search(r"(Connection refused|timed out|rpc_s_access_denied)", out, re.I):
                return ctx.note("Endpoint mapper not accessible anonymously")
            return
        protos = sorted(set(re.findall(r"Protocol:\s+\[(MS-[A-Z0-9]+)\]", out)))
        r.add(RPC_EPM, r"Received \d+ endpoints", detail=f"{total.group(1)} endpoints; {', '.join(protos)}")
        r.tested(RPC_SPOOLER, r"^Protocol:\s+\[MS-")
        r.tested(RPC_EFSR, r"^Protocol:\s+\[MS-")
        if "MS-RPRN" in protos or "MS-PAR" in protos:
            r.add(RPC_SPOOLER, r"\[MS-(RPRN|PAR)\]")
        if "MS-EFSR" in protos:
            r.add(RPC_EFSR, r"\[MS-EFSR\]")


# ----------------------------------------------------------------------------- LDAP
LDAP_ANON = issue(
    "ldap_anon", "LDAP Anonymous Bind Allows Directory Read Access", "High", 7.5,
    "The directory accepts anonymous binds and returns directory objects, disclosing users, groups and other "
    "sensitive information without credentials.",
    "Disable anonymous binds (dsHeuristics on AD, olcDisallows bind_anon on OpenLDAP) and restrict ACLs.")
LDAP_SIGNING = issue(
    "ldap_signing", "LDAP Signing Not Required", "Medium", 5.9,
    "The domain controller accepts simple binds over unsigned/unencrypted LDAP, enabling LDAP relay and "
    "credential interception.",
    "Set 'Domain controller: LDAP server signing requirements' to 'Require signing' and enable LDAP channel binding.")


@register
class LDAPCheck(Check):
    name = "ldap"
    title = "LDAP anonymous bind, LDAP signing"
    ports = (389, 3268)
    services = ("ldap", "globalcatLDAP")
    tools = ("ldapsearch",)

    def run(self, ctx, svc):
        r = ctx.result
        url = f"ldap://{svc.target}:{svc.port}"
        o1 = ctx.run(f'ldapsearch -x -H {url} -s base -b "" namingContexts defaultNamingContext '
                     f'dnsHostName domainFunctionality', timeout=30).output
        if re.search(r"Can't contact LDAP server", o1):
            return ctx.fail("LDAP server not reachable")
        base = re.search(r"^defaultNamingContext:\s*(.+)$", o1, re.M) or re.search(r"^namingContexts:\s*(.+)$", o1, re.M)
        is_ad = bool(re.search(r"domainFunctionality", o1))
        if base:
            b = base.group(1).strip()
            o2 = ctx.run(f'ldapsearch -x -H {url} -b "{b}" -s sub -z 15 "(objectClass=*)" dn', timeout=40).output
            r.tested(LDAP_ANON, r"(successful bind must be completed|Operations error|# numEntries: 0|result: 1 )")
            ent = re.search(r"^# numEntries:\s*(\d+)", o2, re.M)
            if ent and int(ent.group(1)) > 0 and not re.search(r"successful bind must be completed|Operations error", o2):
                r.add(LDAP_ANON, r"^(dn:|# numEntries:)", detail=f"{ent.group(1)}+ objects readable under {b}")
        if is_ad:
            o3 = ctx.run(f'ldapsearch -x -H {url} -D "pieva-probe@invalid.local" -w "PieVa-Invalid-1" -s base -b "" '
                         f'dnsHostName', timeout=30).output
            r.tested(LDAP_SIGNING, r"Strong\(er\) authentication required")
            if re.search(r"Invalid credentials \(49\)", o3):
                r.add(LDAP_SIGNING, r"Invalid credentials \(49\)",
                      detail="Simple bind over cleartext LDAP processed (no strongerAuthRequired)")
            elif re.search(r"Strong\(er\) authentication required", o3):
                ctx.note("LDAP signing is enforced")


# ----------------------------------------------------------------------------- RDP
RDP_NLA = issue(
    "rdp_nla", "Remote Desktop Network Level Authentication (NLA) Not Enforced", "Medium", 5.3,
    "The RDP service accepts connections that do not use NLA/CredSSP, exposing the login screen before "
    "authentication and increasing exposure to brute force and pre-auth vulnerabilities (e.g. BlueKeep).",
    "Enable 'Require user authentication for remote connections by using Network Level Authentication'.")
RDP_WEAK_ENC = issue(
    "rdp_weak_enc", "Remote Desktop Weak Encryption Level Supported", "Medium", 4.3,
    "The RDP service supports Standard RDP Security with 40/56-bit RC4 or 'Client Compatible' encryption, which "
    "is vulnerable to man-in-the-middle attacks.",
    "Set the security layer to SSL/TLS and the encryption level to High or FIPS Compliant.")
RDP_MS12 = issue(
    "rdp_ms12_020", "Microsoft RDP Remote Code Execution (MS12-020)", "Critical", 9.3,
    "The host is vulnerable to MS12-020, which allows remote code execution or denial of service via RDP.",
    "Apply Microsoft security update MS12-020 and enforce NLA.")
NTLM_INFO = issue(
    "ntlm_info", "Internal Domain / Host Information Disclosure via NTLM", "Low", 5.3,
    "The service returns an NTLM challenge revealing the internal NetBIOS/DNS domain name, host name and OS "
    "build without authentication.",
    "Restrict access to the service; where possible disable NTLM authentication on internet-facing endpoints.")


@register
class RDPCheck(Check):
    name = "rdp"
    title = "RDP: NLA, weak encryption, MS12-020, NTLM info"
    ports = (3389,)
    services = ("ms-wbt-server",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("--script rdp-enum-encryption,rdp-ntlm-info,rdp-vuln-ms12-020").output
        r.tested(RDP_NLA, r"(Native RDP|SSL):\s+FAILED", r"CredSSP \(NLA\):\s+SUCCESS")
        r.tested(RDP_WEAK_ENC, r"RC4:\s+FAILED", r"Encryption level:\s+(High|FIPS)")
        r.tested(RDP_MS12, r"NOT VULNERABLE")
        if re.search(r"Native RDP:\s+SUCCESS|^\|\s+SSL:\s+SUCCESS", out, re.M):
            r.add(RDP_NLA, r"(Native RDP:\s+SUCCESS|\bSSL:\s+SUCCESS)")
        if re.search(r"(40|56)-bit RC4:\s+SUCCESS|Encryption level:\s+(Low|Client Compatible)", out):
            r.add(RDP_WEAK_ENC, r"((40|56)-bit RC4:\s+SUCCESS|Encryption level:\s+(Low|Client Compatible))")
        if re.search(r"State: VULNERABLE", out):
            r.add(RDP_MS12, r"(State: VULNERABLE|MS12-020)")
        dom = re.search(r"DNS_Domain_Name:\s*(\S+)", out)
        if dom:
            host = re.search(r"DNS_Computer_Name:\s*(\S+)", out)
            r.add(NTLM_INFO, r"(Target_Name|NetBIOS_|DNS_|Product_Version)",
                  detail=f"Domain {dom.group(1)}" + (f", host {host.group(1)}" if host else ""))


# ----------------------------------------------------------------------------- WinRM
WINRM_HTTP = issue(
    "winrm_http", "WinRM Exposed Over Unencrypted HTTP", "Low", 4.3,
    "Windows Remote Management is reachable over HTTP (5985). Although payloads are usually encrypted with "
    "Kerberos/NTLM, the service exposes a remote administration surface and supports password spraying.",
    "Restrict WinRM to management networks, prefer HTTPS (5986) with a trusted certificate.")
WINRM_BASIC = issue(
    "winrm_basic", "WinRM Basic Authentication Enabled Over HTTP", "High", 7.5,
    "WinRM advertises Basic authentication over unencrypted HTTP, so credentials are sent in cleartext.",
    "Disable Basic authentication (winrm set winrm/config/service/auth @{Basic=\"false\"}) and AllowUnencrypted.")


@register
class WinRMCheck(Check):
    name = "winrm"
    title = "WinRM: HTTP exposure, Basic auth"
    ports = (5985, 5986, 47001)
    services = ("wsman", "wsmans")
    tools = ("curl",)

    def run(self, ctx, svc):
        r = ctx.result
        scheme = "https" if svc.port == 5986 or svc.is_tls else "http"
        out = ctx.run(f"curl -sk -i -m 15 -X POST -H 'Content-Type: application/soap+xml;charset=UTF-8' "
                      f"-d '' {scheme}://{svc.target}:{svc.port}/wsman").output
        if not re.search(r"^HTTP/", out, re.M):
            return ctx.fail("No HTTP response from WinRM endpoint")
        if not re.search(r"WWW-Authenticate:\s*(Negotiate|Kerberos|Basic|NTLM)", out, re.I):
            r.status = r.status.NA
            return ctx.note("Port does not look like WinRM")
        r.tested(WINRM_BASIC, r"WWW-Authenticate:\s*(Negotiate|Kerberos|NTLM)")
        if scheme == "http":
            r.add(WINRM_HTTP, r"WWW-Authenticate:")
            if re.search(r"WWW-Authenticate:\s*Basic", out, re.I):
                r.add(WINRM_BASIC, r"WWW-Authenticate:\s*Basic")


# ----------------------------------------------------------------------------- Kerberos
KRB_ENUM = issue(
    "krb_userenum", "Kerberos Username Enumeration", "Low", 5.3,
    "The KDC responds differently to valid and invalid principals, allowing usernames to be enumerated "
    "without authentication. Accounts without pre-authentication may also be AS-REP roastable.",
    "This is inherent to Kerberos; monitor event 4768/4771 for enumeration, ensure all accounts require "
    "pre-authentication and enforce strong passwords.", manual=True)


@register
class KerberosCheck(Check):
    name = "kerberos"
    title = "Kerberos user enumeration (needs --domain)"
    ports = (88,)
    services = ("kerberos-sec", "kerberos")
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        if not ctx.settings.domain:
            r.status = r.status.NA
            return ctx.note("Set --domain REALM to test Kerberos user enumeration")
        realm = ctx.settings.domain.upper()
        users = "/tmp/pieva_krb_users.txt"
        with open(users, "w") as fh:
            fh.write("administrator\nguest\nkrbtgt\nadmin\nsvc_sql\nbackup\n")
        out = ctx.nmap(f"--script krb5-enum-users --script-args krb5-enum-users.realm='{realm}',userdb={users}").output
        found = re.findall(r"^\|\s+(\S+@\S+)", out, re.M)
        if found:
            r.add(KRB_ENUM, r"@" + re.escape(realm), detail=", ".join(found))


# ----------------------------------------------------------------------------- MSSQL
MSSQL_INFO = issue(
    "mssql_info", "Microsoft SQL Server Version / Instance Information Disclosure", "Low", 5.3,
    "The SQL Server discloses its version, instance name and related details to unauthenticated users.",
    "Restrict TCP/1433 and UDP/1434 to application servers; hide the instance (HideInstance) where possible.")
MSSQL_EMPTY = issue(
    "mssql_empty", "Microsoft SQL Server 'sa' Account With Empty Password", "Critical", 9.8,
    "The SQL Server allows login as 'sa' with an empty password, giving full database and likely OS command "
    "execution (xp_cmdshell).",
    "Set a strong password for 'sa' or disable the account and use Windows authentication.")
MSSQL_EOL = issue(
    "mssql_eol", "Unsupported Microsoft SQL Server Version", "High", 7.5,
    "The SQL Server version is past Microsoft end of support and no longer receives security updates.",
    "Upgrade to a supported SQL Server release (2019 or later).")
MSSQL_EOL_MAJOR = {"9": "2005", "10": "2008/2008 R2", "11": "2012", "12": "2014", "13": "2016"}


@register
class MSSQLCheck(Check):
    name = "mssql"
    title = "MSSQL: info disclosure, empty sa, EOL version"
    ports = (1433,)
    services = ("ms-sql-s",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("-sV --script ms-sql-info,ms-sql-ntlm-info,ms-sql-empty-password").output
        r.tested(MSSQL_EMPTY, r"(Login Failed|ms-sql-empty-password)")
        r.tested(MSSQL_EOL, r"(name: Microsoft SQL Server|number:)")
        num = re.search(r"number:\s*(\d+)\.(\d+)", out)
        name = re.search(r"name:\s*(Microsoft SQL Server [^\n]+)", out)
        if num or name:
            r.add(MSSQL_INFO, r"(name: Microsoft SQL Server|number:|Instance name:)",
                  detail=name.group(1).strip() if name else f"{num.group(1)}.{num.group(2)}")
        if num and num.group(1) in MSSQL_EOL_MAJOR:
            r.add(MSSQL_EOL, r"(name: Microsoft SQL Server|number:)", detail=f"SQL Server {MSSQL_EOL_MAJOR[num.group(1)]}")
        if re.search(r"sa:<empty> => Login Success", out):
            r.add(MSSQL_EMPTY, r"sa:<empty> => Login Success")
        dom = re.search(r"DNS_Domain_Name:\s*(\S+)", out)
        if dom:
            r.add(NTLM_INFO, r"(DNS_Domain_Name|DNS_Computer_Name|NetBIOS_)", detail=f"Domain {dom.group(1)}")
