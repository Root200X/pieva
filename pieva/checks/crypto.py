"""TLS/SSL and SSH configuration checks."""
from __future__ import annotations

import re
from datetime import datetime, timezone

from ..models import Service
from .base import Check, issue, register

# ----------------------------------------------------------------------------- TLS
TLS_DEPRECATED = issue(
    "tls_deprecated", "Deprecated SSL/TLS Protocols Supported", "Medium", 5.9,
    "The service accepts connections using deprecated protocols (SSLv2, SSLv3, TLS 1.0 and/or TLS 1.1) "
    "that are affected by known cryptographic weaknesses (POODLE, BEAST and similar).",
    "Disable SSLv2, SSLv3, TLS 1.0 and TLS 1.1. Allow only TLS 1.2 and TLS 1.3.")
TLS_WEAK_CIPHERS = issue(
    "tls_weak_ciphers", "Weak SSL/TLS Cipher Suites Supported", "Medium", 5.9,
    "The service supports weak cipher suites (RC4, DES/3DES, NULL, EXPORT, anonymous, MD5 or keys below 128 bits) "
    "which may allow an attacker to decrypt or tamper with traffic (e.g. SWEET32, Bar Mitzvah).",
    "Remove weak cipher suites. Allow only AEAD suites such as AES-GCM and CHACHA20-POLY1305 with ECDHE key exchange.")
TLS_WEAK_KEY = issue(
    "tls_weak_key", "SSL Certificate with Weak Key or Signature", "Medium", 5.3,
    "The certificate uses a public key shorter than 2048 bits or a weak signature algorithm (MD5/SHA-1).",
    "Re-issue the certificate with an RSA key of at least 2048 bits (or ECDSA P-256+) signed with SHA-256 or stronger.")
TLS_WEAK_DH = issue(
    "tls_weak_dh", "Weak Diffie-Hellman Key Exchange (< 2048 bits)", "Low", 3.7,
    "The service negotiates Diffie-Hellman groups smaller than 2048 bits (Logjam).",
    "Use DH parameters of at least 2048 bits or prefer ECDHE key exchange.")
TLS_EXPIRED = issue(
    "tls_expired", "SSL Certificate Expired", "Medium", 5.3,
    "The certificate presented by the service has expired, so clients cannot validate the server identity.",
    "Renew the certificate and install the new certificate and chain on the service.")
TLS_EXPIRING = issue(
    "tls_expiring", "SSL Certificate Expiring Within 30 Days", "Low", 3.1,
    "The certificate presented by the service will expire within 30 days; once expired, clients will reject it.",
    "Renew the certificate before the expiry date and set up automated renewal/monitoring.")
TLS_SELF_SIGNED = issue(
    "tls_untrusted", "SSL Certificate Cannot Be Trusted (Self-Signed / Untrusted Chain)", "Medium", 6.5,
    "The certificate is self-signed, signed by an unknown CA, or the chain is incomplete, which exposes users "
    "to man-in-the-middle attacks and trains them to accept certificate warnings.",
    "Install a certificate issued by a trusted CA together with the full intermediate chain.")
TLS_MISMATCH = issue(
    "tls_mismatch", "SSL Certificate Hostname Mismatch", "Medium", 5.3,
    "The certificate common name / subject alternative names do not match the host name used to reach the service.",
    "Issue a certificate whose SAN list includes every host name used to access the service.")
TLS_HEARTBLEED = issue(
    "tls_heartbleed", "OpenSSL Heartbleed (CVE-2014-0160)", "High", 7.5,
    "The service is vulnerable to Heartbleed, allowing remote memory disclosure including private keys and session data.",
    "Upgrade OpenSSL immediately, revoke and re-issue certificates and rotate credentials.")
TLS_RENEG = issue(
    "tls_reneg", "Insecure TLS Renegotiation Supported", "Medium", 4.3,
    "The service supports insecure client-initiated renegotiation (CVE-2009-3555).",
    "Disable insecure renegotiation and enable RFC 5746 secure renegotiation only.")
TLS_COMPRESSION = issue(
    "tls_compression", "TLS Compression Enabled (CRIME)", "Low", 3.7,
    "TLS-level compression is enabled, which may allow the CRIME attack to recover secrets such as session cookies.",
    "Disable TLS compression.")

STARTTLS = {21: "--starttls-ftp", 25: "--starttls-smtp", 587: "--starttls-smtp", 110: "--starttls-pop3",
            143: "--starttls-imap", 389: "--starttls-ldap", 5222: "--starttls-xmpp", 5432: "--starttls-psql",
            3306: "--starttls-mysql"}
STARTTLS_SVC = {"ftp": "--starttls-ftp", "smtp": "--starttls-smtp", "submission": "--starttls-smtp",
                "pop3": "--starttls-pop3", "imap": "--starttls-imap", "ldap": "--starttls-ldap",
                "xmpp-client": "--starttls-xmpp", "postgresql": "--starttls-psql"}
TLS_PORTS = (443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 2376, 3269, 3389, 4443, 5061, 5986, 6443,
             7443, 8443, 8834, 9443, 10443)
WEAK_CIPHER_RE = r"(RC4|DES|NULL|EXP|ADH|AECDH|anon|MD5|IDEA|RC2|PSK-NULL)"


def _wildcard_match(name: str, pattern: str) -> bool:
    name, pattern = name.lower().rstrip("."), pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        return name.count(".") == pattern.count(".") and name.endswith(pattern[1:])
    return name == pattern


@register
class TLSCheck(Check):
    name = "tls"
    title = "TLS/SSL configuration (protocols, ciphers, certificate)"
    ports = TLS_PORTS
    tools = ("sslscan", "openssl")

    def match(self, svc: Service, settings) -> bool:
        if svc.proto != "tcp":
            return False
        return svc.is_tls or svc.port in TLS_PORTS

    def run(self, ctx, svc):
        r = ctx.result
        target = f"{svc.target}:{svc.port}"
        flag = "--rdp " if svc.port == 3389 or svc.name == "ms-wbt-server" else ""
        if not svc.is_tls:
            flag += (STARTTLS_SVC.get(svc.name) or STARTTLS.get(svc.port, "")) + " "
        sni = f"--sni-name={svc.hostname} " if svc.hostname else ""
        out = ctx.run(f"sslscan {flag}{sni}{target}".replace("  ", " ")).output

        if not re.search(r"^(Accepted|Preferred)\s", out, re.M):
            if re.search(r"enabled", out) is None:
                r.status = r.status.NA
                ctx.note("No SSL/TLS handshake possible on this port.")
                return

        # test cases performed with sslscan (safe-proof lines boxed green when not vulnerable)
        r.tested(TLS_DEPRECATED, r"^(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+disabled")
        r.tested(TLS_WEAK_CIPHERS, r"^(Preferred|Accepted)\s")
        r.tested(TLS_WEAK_KEY, r"Key Strength:", r"^Signature Algorithm:")
        if re.search(r"^Not valid after:", out, re.M):
            r.tested(TLS_EXPIRED, r"^Not valid (before|after):")
        r.tested(TLS_HEARTBLEED, r"not vulnerable to heartbleed")
        r.tested(TLS_RENEG, r"^(Session renegotiation not supported|Secure session renegotiation supported)")
        r.tested(TLS_COMPRESSION, r"^Compression disabled")
        if svc.hostname:
            r.tested(TLS_MISMATCH, r"^Subject:", r"^Altnames:")

        # protocols
        bad = re.findall(r"^(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\s+enabled", out, re.M)
        if bad:
            r.add(TLS_DEPRECATED, *[rf"^{re.escape(p)}\s+enabled" for p in bad], detail=", ".join(bad))

        # ciphers
        weak = []
        for m in re.finditer(r"^(?:Accepted|Preferred)\s+(\S+)\s+(\d+)\s+bits\s+(\S+)(.*)$", out, re.M):
            proto, bits, cipher, rest = m.group(1), int(m.group(2)), m.group(3), m.group(4)
            if bits < 128 or re.search(WEAK_CIPHER_RE, cipher):
                weak.append(f"{proto} {cipher} ({bits} bits)")
            dh = re.search(r"DHE\s+(\d+)\s+bits", rest)
            if dh and int(dh.group(1)) < 2048 and "Curve" not in rest:
                r.add(TLS_WEAK_DH, re.escape(m.group(0).strip()), detail=f"{cipher} DHE {dh.group(1)} bits")
        if weak:
            r.add(TLS_WEAK_CIPHERS, *[rf"\s{re.escape(w.split()[1])}\s" for w in weak], detail="; ".join(weak))

        # certificate key / signature
        key = re.search(r"^(RSA|DSA|ECC|EC) Key Strength:\s+(\d+)", out, re.M)
        if key and ((key.group(1) in ("RSA", "DSA") and int(key.group(2)) < 2048) or
                    (key.group(1) in ("ECC", "EC") and int(key.group(2)) < 224)):
            r.add(TLS_WEAK_KEY, r"Key Strength:", detail=f"{key.group(1)} {key.group(2)} bits")
        sig = re.search(r"^Signature Algorithm:\s+(\S+)", out, re.M)
        if sig and re.search(r"md5|sha1With", sig.group(1), re.I):
            r.add(TLS_WEAK_KEY, r"^Signature Algorithm:", detail=sig.group(1))

        # validity
        na = re.search(r"^Not valid after:\s+(.+)$", out, re.M)
        if na:
            try:
                exp = datetime.strptime(" ".join(na.group(1).split()), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                if exp < datetime.now(timezone.utc):
                    r.add(TLS_EXPIRED, r"^Not valid after:", detail=f"Expired on {exp:%Y-%m-%d}")
                elif (exp - datetime.now(timezone.utc)).days <= 30:
                    r.add(TLS_EXPIRING, r"^Not valid after:", detail=f"Expires on {exp:%Y-%m-%d}")
                else:
                    r.tested(TLS_EXPIRING, r"^Not valid after:")
            except ValueError:
                pass

        subj = re.search(r"^Subject:\s+(.+)$", out, re.M)
        iss = re.search(r"^Issuer:\s+(.+)$", out, re.M)
        if subj and iss and subj.group(1).strip() == iss.group(1).strip():
            r.add(TLS_SELF_SIGNED, r"^Subject:", r"^Issuer:", detail="Self-signed certificate")

        if re.search(r"^\S+ vulnerable to heartbleed", out, re.M):
            r.add(TLS_HEARTBLEED, r"^\S+ vulnerable to heartbleed")
        if re.search(r"^Insecure session renegotiation supported", out, re.M):
            r.add(TLS_RENEG, r"^Insecure session renegotiation supported")
        if re.search(r"^Compression enabled", out, re.M):
            r.add(TLS_COMPRESSION, r"^Compression enabled")

        # hostname match
        if svc.hostname:
            names = re.findall(r"DNS:([^,\s]+)", out)
            if subj:
                names.append(subj.group(1).strip())
            if names and not any(_wildcard_match(svc.hostname, n) for n in names):
                r.add(TLS_MISMATCH, r"^Subject:", r"^Altnames:", detail=f"{svc.hostname} not in {', '.join(names[:6])}")

        # chain trust (skip for RDP / STARTTLS variants openssl cannot speak easily)
        if not flag.strip() or flag.strip() in ("--starttls-smtp", "--starttls-ftp", "--starttls-imap", "--starttls-pop3"):
            st = ""
            fl = flag.strip()
            if fl:
                st = "-starttls " + fl.replace("--starttls-", "") + " "
            vh = f"-servername {svc.hostname} -verify_hostname {svc.hostname} " if svc.hostname else ""
            o2 = ctx.run(f"openssl s_client -brief {st}{vh}-connect {svc.host}:{svc.port}", timeout=25).output
            r.tested(TLS_SELF_SIGNED, r"^Verification: OK", r"^Verified peername:")
            ver = re.search(r"Verification error:\s*(.+)", o2)
            if ver:
                msg = ver.group(1).strip()
                if "hostname mismatch" in msg.lower():
                    r.add(TLS_MISMATCH, r"Verification error:", detail=msg)
                elif "expired" in msg.lower():
                    r.add(TLS_EXPIRED, r"Verification error:", detail=msg)
                elif "too weak" in msg.lower():
                    r.add(TLS_WEAK_KEY, r"Verification error:", detail=msg)
                else:
                    r.add(TLS_SELF_SIGNED, r"Verification error:", detail=msg)
        else:
            r.tested(TLS_SELF_SIGNED, r"^Issuer:")


# ----------------------------------------------------------------------------- SSH
SSH_WEAK = issue(
    "ssh_weak_algos", "SSH Weak Algorithms Supported", "Medium", 5.3,
    "The SSH server supports weak key exchange, host key, encryption or MAC algorithms (e.g. SHA-1, CBC mode, "
    "small DH groups, arcfour) that reduce the security of the encrypted channel.",
    "Restrict KexAlgorithms, Ciphers, MACs and HostKeyAlgorithms in sshd_config to modern algorithms "
    "(curve25519-sha256, aes256-gcm@openssh.com, chacha20-poly1305@openssh.com, hmac-sha2-*-etm@openssh.com).")
SSH_WARN = issue(
    "ssh_warn_algos", "SSH Server Supports Algorithms With Known Weaknesses (Warnings)", "Low", 2.6,
    "ssh-audit reports algorithms with warnings (e.g. CBC ciphers, 1024-bit moduli, 64-bit tag MACs).",
    "Remove the algorithms flagged with [warn] from the server configuration.")
SSH_TERRAPIN = issue(
    "ssh_terrapin", "SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)", "Medium", 5.9,
    "The server supports ChaCha20-Poly1305 or Encrypt-then-MAC modes without strict key exchange, allowing a "
    "man-in-the-middle to truncate the start of the secure channel.",
    "Upgrade the SSH server to a version supporting strict KEX (OpenSSH 9.6+) or disable chacha20-poly1305 "
    "and *-etm MACs.")
SSH_CVE = issue(
    "ssh_cve", "SSH Server Version With Known Vulnerabilities", "Medium", 6.5,
    "The SSH server version reported in the banner is associated with publicly known CVEs. Vendors sometimes "
    "backport fixes, so confirm the actual patch level.",
    "Upgrade the SSH server to the latest vendor-supported release.", manual=True)
SSH_BANNER = issue(
    "ssh_banner", "SSH Server Version Disclosure", "Low", 2.6,
    "The SSH banner discloses the exact server software and version, helping attackers select exploits.",
    "Where supported, minimise version information in the banner (e.g. DebianBanner no) and keep the server patched.")

WEAK_SSH = re.compile(r"(diffie-hellman-group1-|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|"
                      r"gss-.*sha1|ssh-dss|arcfour|3des|blowfish|cast128|-cbc|hmac-md5|hmac-sha1(-96)?$|"
                      r"umac-64@|hmac-ripemd|rijndael)", re.I)


@register
class SSHCheck(Check):
    name = "ssh"
    title = "SSH weak crypto, Terrapin, version disclosure"
    ports = (22, 2222)
    services = ("ssh",)

    def run(self, ctx, svc):
        r = ctx.result
        if ctx.tool("ssh-audit"):
            out = ctx.run(f"ssh-audit -p {svc.port} {svc.target}", timeout=60).output
            if re.search(r"(timed out|Connection refused|cannot connect|No route)", out, re.I) and "(gen)" not in out:
                return ctx.fail("SSH service did not respond")
            r.tested(SSH_WEAK, r"^\((kex|key|enc|mac)\)\s+\S+.*--\s+\[info\]")
            r.tested(SSH_TERRAPIN, r"kex-strict-s-v00@openssh\.com")
            r.tested(SSH_BANNER, r"^\(gen\) (banner|software):")
            fails = re.findall(r"^\((kex|key|enc|mac)\)\s+(\S+).*--\s+\[fail\]", out, re.M)
            warns = re.findall(r"^\((kex|key|enc|mac)\)\s+(\S+).*--\s+\[warn\]", out, re.M)
            if fails:
                r.add(SSH_WEAK, r"--\s+\[fail\]", detail=", ".join(sorted({a for _, a in fails})))
            elif warns:
                r.add(SSH_WARN, r"--\s+\[warn\]", detail=", ".join(sorted({a for _, a in warns})))
            cves = re.findall(r"^\(cve\)\s+(CVE-\d+-\d+)", out, re.M)
            if "CVE-2023-48795" in cves or self._terrapin(out):
                r.add(SSH_TERRAPIN, r"(CVE-2023-48795|chacha20-poly1305@openssh\.com|-etm@openssh\.com)")
            other = [c for c in cves if c != "CVE-2023-48795"]
            if other:
                r.add(SSH_CVE, r"^\(cve\)", detail=", ".join(other))
            banner = re.search(r"^\(gen\) banner:\s+(.+)$", out, re.M)
        else:
            out = ctx.nmap("-sV --script ssh2-enum-algos").output
            r.tested(SSH_WEAK, r"^\|\s{5,}\S+\s*$")
            r.tested(SSH_TERRAPIN, r"kex-strict-s-v00@openssh\.com")
            r.tested(SSH_BANNER, r"/tcp\s+open\s+ssh")
            algos = re.findall(r"^\|\s{5,}(\S+)\s*$", out, re.M)
            weak = sorted({a for a in algos if WEAK_SSH.search(a)})
            if weak:
                r.add(SSH_WEAK, *[rf"\s{re.escape(a)}\s*$" for a in weak], detail=", ".join(weak))
            if self._terrapin(out):
                r.add(SSH_TERRAPIN, r"(chacha20-poly1305@openssh\.com|-etm@openssh\.com)")
            banner = re.search(r"^\d+/tcp\s+open\s+ssh\s+(.+)$", out, re.M)
        if banner and re.search(r"\d", re.sub(r"^SSH-\d\.\d+-", "", banner.group(1).strip())):
            r.add(SSH_BANNER, r"(\(gen\) banner:|/tcp\s+open\s+ssh)", detail=banner.group(1).strip())

    @staticmethod
    def _terrapin(out: str) -> bool:
        vuln_mode = re.search(r"chacha20-poly1305@openssh\.com|-etm@openssh\.com", out)
        strict = re.search(r"kex-strict-s-v00@openssh\.com", out)
        return bool(vuln_mode and not strict)
