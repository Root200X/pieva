"""Offline parser tests: feed realistic tool output to each check and assert findings."""
import os
from pieva.checks import REGISTRY
from pieva.models import Result, Service, Step
from pieva.runner import Ctx, Settings
import pieva.runner as runner

SMB = """PORT    STATE SERVICE
445/tcp open  microsoft-ds
Host script results:
| smb-protocols:
|   dialects:
|     NT LM 0.12 (SMBv1) [dangerous, but default]
|     2:0:2
|_    3:1:1
| smb2-security-mode:
|   3:1:1:
|_    Message signing enabled but not required
| smb-vuln-ms17-010:
|   VULNERABLE:
|   Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)
|     State: VULNERABLE
|     IDs:  CVE:CVE-2017-0143"""
SMBCLIENT = """Anonymous login successful

	Sharename       Type      Comment
	---------       ----      -------
	ADMIN$          Disk      Remote Admin
	IPC$            IPC       Remote IPC
	Public          Disk"""
RDP = """3389/tcp open  ms-wbt-server
| rdp-enum-encryption:
|   Security layer
|     CredSSP (NLA): SUCCESS
|     CredSSP with Early User Auth: SUCCESS
|     Native RDP: SUCCESS
|     RDSTLS: SUCCESS
|     SSL: SUCCESS
|   RDP Encryption level: Client Compatible
|     40-bit RC4: SUCCESS
|     56-bit RC4: SUCCESS
|_  RDP Protocol Version:  RDP 5.x, 5.1
| rdp-ntlm-info:
|   Target_Name: CORP
|   NetBIOS_Domain_Name: CORP
|   DNS_Domain_Name: corp.local
|   DNS_Computer_Name: dc01.corp.local
|_  Product_Version: 10.0.17763"""
LDAP_ROOT = """# extended LDIF
dn:
namingContexts: DC=corp,DC=local
defaultNamingContext: DC=corp,DC=local
domainFunctionality: 7
# numEntries: 1"""
LDAP_SUB = """dn: DC=corp,DC=local
dn: CN=Users,DC=corp,DC=local
# numResponses: 16
# numEntries: 15"""
LDAP_BIND = "ldap_bind: Invalid credentials (49)\n\tadditional info: 80090308: LdapErr: DSID-0C09041C"
DIG = """;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1
;; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 1
;; ANSWER SECTION:
www.example.com.	300	IN	A	93.184.215.14"""
DIGVER = 'version.bind.		0	CH	TXT	"9.11.4-P2-RedHat-9.11.4-26.P2.el7"'
SIXTYONE = "Scanning 1 hosts, 30 communities\n10.0.0.9 [public] Linux sw01 3.10.0 #1 SMP x86_64"
MSSQL = """1433/tcp open  ms-sql-s Microsoft SQL Server 2012 11.00.7001.00; SP4
| ms-sql-info:
|   10.0.0.5:1433:
|     Version:
|       name: Microsoft SQL Server 2012 SP4
|       number: 11.00.7001.00
| ms-sql-empty-password:
|   [10.0.0.5:1433]
|_    sa:<empty> => Login Success"""
SSHAUDIT = """# general
(gen) banner: SSH-2.0-OpenSSH_7.4
(gen) software: OpenSSH 7.4
# security
(cve) CVE-2018-15473                  -- (CVSSv2: 5.3) enumerate usernames
# key exchange algorithms
(kex) curve25519-sha256@libssh.org    -- [info] available since OpenSSH 6.5
(kex) diffie-hellman-group1-sha1      -- [fail] using small 1024-bit modulus
# encryption algorithms (ciphers)
(enc) chacha20-poly1305@openssh.com   -- [info] available since OpenSSH 6.5
(enc) aes128-cbc                      -- [warn] using weak cipher mode
# message authentication code algorithms
(mac) hmac-sha1                       -- [fail] using broken SHA-1 hash algorithm"""
SHOWMOUNT = "Export list for 10.0.0.7:\n/srv/nfs/share *\n/home         10.0.0.0/24"
VNC = """5900/tcp open  vnc
| vnc-info:
|   Protocol version: 3.8
|   Security types:
|_    None (1)"""
VULNERS = """PORT   STATE SERVICE VERSION
80/tcp open  http    Apache httpd 2.4.49
| vulners:
|   cpe:/a:apache:http_server:2.4.49:
|     	CVE-2021-41773	7.5	https://vulners.com/cve/CVE-2021-41773
|     	CVE-2021-42013	9.8	https://vulners.com/cve/CVE-2021-42013"""
NUCLEI = "[apache-detect] [http] [info] http://10.0.0.1/ [Apache/2.4.49]\n[CVE-2021-41773] [http] [critical] http://10.0.0.1/cgi-bin/.%2e/.%2e/etc/passwd"
MYSQL = """3306/tcp open  mysql MySQL 5.5.62
| mysql-info:
|   Protocol: 10
|   Version: 5.5.62
| mysql-empty-password:
|_  root account has empty password"""
SMTP = """220 mail.corp.local ESMTP Postfix (Debian/GNU)
250-mail.corp.local
250-PIPELINING
250-AUTH PLAIN LOGIN
250 8BITMIME
252 2.0.0 root
502 5.5.2 Error: command not recognized"""
SMTP_NMAP = "| smtp-open-relay: Server is an open relay (16/16 tests)\n|  MAIL FROM:<> -> RCPT TO:<relaytest@nmap.scanme.org>"
DOCKER = '{"Platform":{"Name":"Docker Engine - Community"},"Version":"20.10.7","ApiVersion":"1.41"}'
IPMI = """623/udp open  asf-rmcp
| ipmi-version:
|   Version:
|     IPMI-2.0
|_  Level: 1.5, 2.0
| ipmi-cipher-zero:
|   VULNERABLE:
|   IPMI 2.0 RAKP Cipher Zero Authentication Bypass
|     State: VULNERABLE"""

CANNED = [
    ("smb-protocols", SMB), ("smbclient", SMBCLIENT), ("rdp-enum", RDP),
    ('-s base -b "" namingContexts', LDAP_ROOT), ("-s sub -z 15", LDAP_SUB), ("pieva-probe@", LDAP_BIND),
    ("version.bind", DIGVER), ("dig @", DIG), ("onesixtyone", SIXTYONE), ("snmpwalk", "SNMPv2-MIB::sysDescr.0 = STRING: Linux"),
    ("ms-sql", MSSQL), ("ssh-audit", SSHAUDIT), ("showmount", SHOWMOUNT), ("vnc-info", VNC), ("vulners", VULNERS),
    ("nuclei", NUCLEI), ("mysql-info", MYSQL), ("EHLO", SMTP), ("smtp-open-relay", SMTP_NMAP), ("/version", DOCKER),
    ("ipmi-version", IPMI),
]


class FakeCtx(Ctx):
    def run(self, cmd, timeout=None, shell=False, display=None, record=True, stdin=None):
        c = cmd if isinstance(cmd, str) else " ".join(cmd)
        out = next((o for k, o in CANNED if k in c), "")
        st = Step(cmd=c, output=out, rc=0)
        if record:
            self.result.steps.append(st)
        return st


def run(name, port, proto="tcp", svc_name="", settings=None, host="10.0.0.5"):
    runner._which_cache.clear()
    runner.which = lambda n: "/usr/bin/" + n
    chk = REGISTRY[name]
    svc = Service(host=host, port=port, proto=proto, name=svc_name)
    res = Result(check=name, host=host, port=port, proto=proto)
    target = [svc] if chk.per_host else svc
    chk.run(FakeCtx(res, settings or Settings()), target)
    res.finalize()
    return res, {i.key for i in res.issues}


def test_all():
    cases = [
        ("smb", 445, "tcp", {"smb_v1", "smb_signing", "smb_ms17_010", "smb_null"}),
        ("rdp", 3389, "tcp", {"rdp_nla", "rdp_weak_enc", "ntlm_info"}),
        ("ldap", 389, "tcp", {"ldap_anon", "ldap_signing"}),
        ("dns", 53, "udp", {"dns_recursion", "dns_version"}),
        ("snmp", 161, "udp", {"snmp_default"}),
        ("mssql", 1433, "tcp", {"mssql_info", "mssql_eol", "mssql_empty"}),
        ("ssh", 22, "tcp", {"ssh_weak_algos", "ssh_cve", "ssh_banner", "ssh_terrapin"}),
        ("nfs", 2049, "tcp", {"nfs_world"}),
        ("vnc", 5900, "tcp", {"vnc_noauth"}),
        ("cve", 80, "tcp", {"cve_80"}),
        ("nuclei", 80, "tcp", {"nuclei_CVE-2021-41773", "nuclei_apache-detect"}),
        ("mysql", 3306, "tcp", {"mysql_empty", "db_version"}),
        ("smtp", 25, "tcp", {"smtp_notls", "smtp_auth_clear", "smtp_vrfy", "banner_version", "smtp_relay"}),
        ("containers", 2375, "tcp", {"docker_api"}),
        ("ipmi", 623, "udp", {"ipmi_cipher0", "ipmi_rakp"}),
    ]
    failed = 0
    for name, port, proto, expected in cases:
        res, got = run(name, port, proto)
        ok = expected <= got
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'} {name:<11} status={res.status.value:<20} got={sorted(got)}"
              + ("" if ok else f"  MISSING={sorted(expected - got)}"))
    assert failed == 0, f"{failed} parser test(s) failed"


if __name__ == "__main__":
    test_all()


SAFE_CANNED = [
    ("smb-protocols", "| smb-protocols:\n|   dialects:\n|     2:1:0\n|_    3:1:1\n| smb2-security-mode:\n|   3:1:1:\n|_    Message signing enabled and required"),
    ("smbclient", "session setup failed: NT_STATUS_ACCESS_DENIED"),
    ("rdp-enum", "| rdp-enum-encryption:\n|   Security layer\n|     CredSSP (NLA): SUCCESS\n|     CredSSP with Early User Auth: SUCCESS\n|_    RDSTLS: SUCCESS"),
    ("dig @", ";; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 1\n;; flags: qr rd; QUERY: 1, ANSWER: 0"),
    ("ssh-audit", "(gen) banner: SSH-2.0-OpenSSH\n(kex) curve25519-sha256 -- [info] ok\n(kex) kex-strict-s-v00@openssh.com -- [info] strict\n(enc) chacha20-poly1305@openssh.com -- [info] ok"),
    ("vnc-info", "| vnc-info:\n|   Protocol version: 3.8\n|   Security types:\n|_    VNC Authentication (2)"),
]


def test_safe():
    global CANNED
    saved, CANNED = CANNED, SAFE_CANNED
    bad = 0
    try:
        for name, port, proto, allowed in [("smb", 445, "tcp", set()), ("rdp", 3389, "tcp", set()),
                                            ("dns", 53, "udp", set()), ("ssh", 22, "tcp", set()),
                                            ("vnc", 5900, "tcp", {"vnc_exposed"})]:
            res, got = run(name, port, proto)
            ok = got <= allowed
            if name == "smb":  # not-vulnerable test cases must be recorded with a green proof pattern
                nv = {t["issue"].key: t["safe"] for t in res.tests if res.test_status(t["issue"].key) == "Not Vulnerable"}
                ok = ok and "smb_signing" in nv and nv["smb_signing"] and "smb_null" in nv
            bad += not ok
            print(f"{'PASS' if ok else 'FAIL'} safe-{name:<6} status={res.status.value:<20} got={sorted(got)}")
    finally:
        CANNED = saved
    assert bad == 0


def test_fast_scanners():
    """Fast-scanner output parsing + nmap confirmation: a port nmap does not confirm open is never reported."""
    import tempfile
    from pieva import discovery as d
    outs = {
        "rustscan": "Open 10.0.0.5:22\n10.0.0.5 -> [22,443]\n10.0.0.6 -> [80]\n",
        "naabu": "10.0.0.5:22\n10.0.0.5:443\n10.0.0.6:80\n",
    }
    tmp = tempfile.mkdtemp()
    open(os.path.join(tmp, "targets_ips.txt"), "w").write("10.0.0.5\n10.0.0.6\n")
    real_cap, real_nmap, real_parse = d._run_capture, d._run_nmap, d.parse_nmap_xml
    bad = 0
    try:
        for sc, out in outs.items():
            d._run_capture = lambda args, f, p, timeout=0, out=out: out
            got = d.fast_sweep(sc, ["10.0.0.5", "10.0.0.6"], list(range(1, 65536)), tmp, 300, True, None)
            ok = got == [("10.0.0.5", 22), ("10.0.0.5", 443), ("10.0.0.6", 80)]
            bad += not ok
            print(f"{'PASS' if ok else 'FAIL'} parse-{sc:<9} {got}")
        # phase 2: nmap confirms 22 and 80 only -> 443 must be dropped (fast-scanner false positive)
        from pieva.models import Service
        from pieva.targets import parse_targets
        d.fast_sweep = (lambda *a, **k: [("10.0.0.5", 22), ("10.0.0.5", 443), ("10.0.0.6", 80)])
        d._run_nmap = lambda args, p: 0
        confirmed = {"10.0.0.5": [Service("10.0.0.5", 22, "tcp", name="ssh")], "10.0.0.6": [Service("10.0.0.6", 80, "tcp", name="http")]}
        d.parse_nmap_xml = lambda path, proto="tcp": confirmed.get(os.path.basename(path)[:-4], [])
        tg, _ = parse_targets(["10.0.0.5", "10.0.0.6"])
        svcs, _ = d.nmap_discover(tg, list(range(1, 65536)), [], tmp, True, scanner="rustscan")
        ok = sorted((s.host, s.port) for s in svcs) == [("10.0.0.5", 22), ("10.0.0.6", 80)]
        bad += not ok
        print(f"{'PASS' if ok else 'FAIL'} no-false-positive  kept={sorted((s.host, s.port) for s in svcs)}")
    finally:
        d._run_capture, d._run_nmap, d.parse_nmap_xml = real_cap, real_nmap, real_parse
        import importlib
        importlib.reload(d)
    assert bad == 0


if __name__ == "__main__":
    test_safe()
    test_fast_scanners()
