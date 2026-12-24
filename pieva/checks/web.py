"""Web checks: HTTP misconfiguration, CORS, content discovery, nikto, nuclei, CVE lookup."""
from __future__ import annotations

import os
import re
from datetime import datetime

from ..models import Issue, Step
from .base import Check, http_url, issue, register

WEB_PORTS = (80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443, 3000, 5000, 7001, 7443, 10443, 4443)
WEB_EXCLUDE = {5985, 5986, 47001, 2375, 2376, 10250, 10255, 2379, 6443, 9200, 5984, 3389, 593}
HTTP_NAMES = ("http", "https", "http-alt", "http-proxy", "https-alt", "http-mgmt", "ssl/http", "webcache")


def is_web(svc, settings) -> bool:
    if svc.proto != "tcp" or svc.port in WEB_EXCLUDE:
        return False
    if svc.port in (settings.http_ports or []):
        return True
    if svc.name:
        return svc.name in HTTP_NAMES or svc.name.startswith("http")
    return svc.port in WEB_PORTS


EVIL = "evil-pieva.com"

HTTP_SERVER_VER = issue(
    "http_server_version", "Web Server Version Disclosure", "Low", 3.7,
    "HTTP response headers (Server, X-Powered-By, X-AspNet-Version) disclose the web server or framework version.",
    "Suppress version details (ServerTokens Prod, server_tokens off, removeServerHeader, remove X-Powered-By).")
HTTP_HOST_INJ = issue(
    "http_host_injection", "Host Header Injection", "Medium", 5.4,
    "The application reflects an attacker-controlled Host header in redirects or page content, which can enable "
    "password-reset poisoning, cache poisoning and phishing.",
    "Validate the Host header against an allow-list and build absolute URLs from server-side configuration.")
HTTP_TRACE = issue(
    "http_trace", "HTTP TRACE Method Enabled (Cross-Site Tracing)", "Low", 3.7,
    "The web server responds to TRACE requests by echoing the request, which can expose HttpOnly cookies or "
    "credentials in some attack scenarios (XST).",
    "Disable TRACE (Apache: TraceEnable off; IIS: request filtering verbs).")
HTTP_HEADERS = issue(
    "http_sec_headers", "Missing HTTP Security Headers", "Low", 3.1,
    "Recommended security headers are missing from HTTP responses, reducing browser-side defences against XSS, "
    "MIME sniffing and information leakage.",
    "Add Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy headers.")
HTTP_HSTS = issue(
    "http_hsts", "HTTP Strict Transport Security (HSTS) Not Enforced", "Low", 3.7,
    "The HTTPS service does not send a Strict-Transport-Security header, so browsers may be downgraded to HTTP "
    "by a man-in-the-middle (SSL stripping).",
    "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all HTTPS responses.")
HTTP_CLICKJACK = issue(
    "http_clickjacking", "Clickjacking (Missing X-Frame-Options / CSP frame-ancestors)", "Medium", 4.3,
    "The page can be embedded in a frame on any origin, allowing UI-redress attacks that trick users into "
    "performing actions.",
    "Send 'X-Frame-Options: DENY' (or SAMEORIGIN) and/or 'Content-Security-Policy: frame-ancestors 'self''.")
HTTP_COOKIE = issue(
    "http_cookie_flags", "Cookies Without Secure / HttpOnly / SameSite Flags", "Low", 3.1,
    "One or more cookies are set without the Secure, HttpOnly or SameSite attributes, increasing exposure to "
    "theft via XSS, sniffing or CSRF.",
    "Set Secure, HttpOnly and SameSite=Lax/Strict on all session cookies.")
HTTP_DIRLIST = issue(
    "http_dirlisting", "Directory Listing Enabled", "Medium", 5.3,
    "The web server returns automatic directory indexes, exposing file names and potentially sensitive files.",
    "Disable directory browsing (Options -Indexes, autoindex off, IIS directoryBrowse enabled=false).")
HTTP_METHODS = issue(
    "http_methods", "Potentially Dangerous HTTP Methods Allowed (PUT/DELETE/WebDAV)", "Medium", 5.3,
    "The server advertises PUT, DELETE or WebDAV methods. If not properly restricted these may allow file upload "
    "or deletion.",
    "Disable unused HTTP methods and WebDAV; restrict state-changing methods to authenticated users.", manual=True)
HTTP_CLEAR_LOGIN = issue(
    "http_cleartext_login", "Login Form Served Over Unencrypted HTTP", "Medium", 5.9,
    "A page containing a password field is served over plain HTTP, so credentials can be intercepted.",
    "Serve the application only over HTTPS and redirect all HTTP requests to HTTPS with HSTS.")

CORS_REFLECT_CRED = issue(
    "cors_reflect_cred", "CORS Misconfiguration: Arbitrary Origin Reflected With Credentials", "High", 8.1,
    "The server reflects any Origin in Access-Control-Allow-Origin and sets Access-Control-Allow-Credentials: true, "
    "allowing malicious sites to read authenticated responses on behalf of victims.",
    "Validate Origin against a strict allow-list; never reflect arbitrary origins when credentials are allowed.")
CORS_REFLECT = issue(
    "cors_reflect", "CORS Misconfiguration: Arbitrary Origin Reflected", "Medium", 5.3,
    "The server reflects any Origin in Access-Control-Allow-Origin, allowing any website to read responses that "
    "do not require cookies (e.g. token-based or internal APIs).",
    "Validate Origin against a strict allow-list of trusted domains.")
CORS_NULL = issue(
    "cors_null", "CORS Misconfiguration: 'null' Origin Trusted", "Medium", 5.3,
    "The server trusts the 'null' origin, which can be sent from sandboxed iframes and local files controlled by "
    "an attacker.",
    "Remove 'null' from the allowed origins list.")


def split_last_response(headers_dump: str) -> str:
    """curl -D - -L prints every hop; return the final response's headers."""
    blocks = re.split(r"(?=^HTTP/\S+\s+\d{3})", headers_dump, flags=re.M)
    blocks = [b for b in blocks if b.startswith("HTTP/")]
    return blocks[-1] if blocks else headers_dump


@register
class HTTPCheck(Check):
    name = "http"
    title = "HTTP: headers, version disclosure, Host injection, TRACE, methods"
    ports = WEB_PORTS
    tools = ("curl",)
    category = "web"

    def match(self, svc, settings):
        return is_web(svc, settings)

    def run(self, ctx, svc):
        r = ctx.result
        url = http_url(svc)
        h = ctx.run(f"curl -sk -m 20 -L --max-redirs 3 -D - -o /dev/null {url}").output
        r.tested(HTTP_SERVER_VER, r"^Server:")
        r.tested(HTTP_HEADERS, r"^(content-security-policy|x-content-type-options|referrer-policy):")
        r.tested(HTTP_CLICKJACK, r"^x-frame-options:|frame-ancestors")
        if url.startswith("https"):
            r.tested(HTTP_HSTS, r"^strict-transport-security:")
        if re.search(r"^set-cookie:", h, re.I | re.M):
            r.tested(HTTP_COOKIE, r"^set-cookie:.*(httponly|samesite|secure)")
        if not re.search(r"^HTTP/", h, re.M):
            return ctx.fail("No HTTP response")
        final = split_last_response(h)
        final_https = "https://" in url or re.search(r"^location:\s*https://", h, re.I | re.M)

        server = re.findall(r"^(Server|X-Powered-By|X-AspNet-Version|X-AspNetMvc-Version):\s*(.+)$", h, re.I | re.M)
        leaks = [f"{k}: {v.strip()}" for k, v in server if re.search(r"\d", v)]
        if leaks:
            r.add(HTTP_SERVER_VER, r"^(Server|X-Powered-By|X-AspNet(Mvc)?-Version):.*\d", detail="; ".join(sorted(set(leaks))))

        lower = final.lower()
        missing = [x for x in ("content-security-policy", "x-content-type-options", "referrer-policy")
                   if f"\n{x}:" not in "\n" + lower]
        if missing:
            r.add(HTTP_HEADERS, r"^HTTP/\S+\s+\d{3}", detail="Missing: " + ", ".join(missing))
        if "\nx-frame-options:" not in "\n" + lower and "frame-ancestors" not in lower:
            r.add(HTTP_CLICKJACK, r"^HTTP/\S+\s+\d{3}")
        if url.startswith("https") and "\nstrict-transport-security:" not in "\n" + lower:
            r.add(HTTP_HSTS, r"^HTTP/\S+\s+\d{3}")
        bad_cookies = []
        for c in re.findall(r"^set-cookie:\s*(.+)$", h, re.I | re.M):
            flags = c.lower()
            miss = [f for f in ("httponly", "samesite") if f not in flags]
            if url.startswith("https") and "secure" not in flags:
                miss.append("secure")
            if miss:
                bad_cookies.append(f"{c.split('=')[0]} (no {', '.join(miss)})")
        if bad_cookies:
            r.add(HTTP_COOKIE, r"^set-cookie:", detail="; ".join(bad_cookies))

        # Host header injection
        o = ctx.run(f"curl -sk -i -m 20 -H 'Host: {EVIL}' {url}").output
        r.tested(HTTP_HOST_INJ, r"^HTTP/\S+\s+\d{3}", r"^location:")
        if re.search(rf"^location:\s*\S*{re.escape(EVIL)}", o, re.I | re.M) or \
                re.search(rf"(href|src|action)=[\"']?https?://{re.escape(EVIL)}", o, re.I):
            r.add(HTTP_HOST_INJ, re.escape(EVIL))
        else:
            r.steps[-1].output = self._trim_body(o)

        # TRACE
        o = ctx.run(f"curl -sk -i -m 20 -X TRACE -H 'X-PieVa-Trace: probe' {url}").output
        r.tested(HTTP_TRACE, r"^HTTP/\S+\s+(400|403|404|405|501)")
        if re.search(r"^HTTP/\S+\s+200", o, re.M) and re.search(r"(?i)x-pieva-trace:\s*probe", o.split("\n\n", 1)[-1] if "\n\n" in o else o) \
                and re.search(r"^TRACE /", o, re.M):
            r.add(HTTP_TRACE, r"(^TRACE /|^X-PieVa-Trace)")
        else:
            r.steps[-1].output = self._trim_body(o)

        # OPTIONS
        o = ctx.run(f"curl -sk -i -m 20 -X OPTIONS {url}").output
        r.tested(HTTP_METHODS, r"^(Allow|Public):")
        allow = re.search(r"^(Allow|Public|Access-Control-Allow-Methods):\s*(.+)$", o, re.I | re.M)
        if allow and re.search(r"\b(PUT|DELETE|PROPFIND|MKCOL|MOVE|COPY)\b", allow.group(2), re.I):
            r.add(HTTP_METHODS, r"^(Allow|Public|Access-Control-Allow-Methods):", detail=allow.group(2).strip())
        else:
            r.steps[-1].output = self._trim_body(o)

        # body-based checks (directory listing, cleartext login)
        body = ctx.run(f"curl -sk -m 20 -L --max-redirs 3 {url}", record=False).output
        hits = [ln.strip()[:200] for ln in body.splitlines()
                if re.search(r"(<title>Index of|Directory Listing For|\[To Parent Directory\]|type=[\"']?password)", ln, re.I)]
        if hits:
            r.steps.append(Step(cmd=f"curl -sk -L {url} | grep -iE 'Index of|Parent Directory|type=\"?password'",
                                output="\n".join(hits[:15]), rc=0,
                                ts=datetime.now().astimezone().isoformat(timespec="seconds")))
            if any(re.search(r"Index of|Directory Listing|Parent Directory", x, re.I) for x in hits):
                r.add(HTTP_DIRLIST, r"(Index of|Directory Listing|Parent Directory)")
            if not final_https and any("password" in x.lower() for x in hits):
                r.add(HTTP_CLEAR_LOGIN, r"type=[\"']?password")

    @staticmethod
    def _trim_body(o: str, keep: int = 25) -> str:
        head, _, body = o.partition("\n\n")
        lines = body.splitlines()
        if len(lines) > 5:
            body = "\n".join(lines[:5]) + f"\n... [{len(lines) - 5} body lines trimmed]"
        return (head + ("\n\n" + body if body else ""))


@register
class CORSCheck(Check):
    name = "cors"
    title = "CORS arbitrary origin / null origin reflection"
    ports = WEB_PORTS
    tools = ("curl",)
    category = "web"

    def match(self, svc, settings):
        if settings.cors_ports:
            return svc.proto == "tcp" and svc.port in settings.cors_ports
        return is_web(svc, settings)

    def run(self, ctx, svc):
        r = ctx.result
        url = http_url(svc)
        o = ctx.run(f"curl -sk -m 20 -D - -o /dev/null -H 'Origin: https://{EVIL}' {url}").output
        r.tested(CORS_REFLECT_CRED, r"^access-control-allow-origin:")
        r.tested(CORS_REFLECT, r"^access-control-allow-origin:")
        if not re.search(r"^HTTP/", o, re.M):
            return ctx.fail("No HTTP response")
        if re.search(rf"^access-control-allow-origin:\s*https://{re.escape(EVIL)}", o, re.I | re.M):
            if re.search(r"^access-control-allow-credentials:\s*true", o, re.I | re.M):
                r.add(CORS_REFLECT_CRED, r"^access-control-allow-(origin|credentials):")
                r.tests = [t for t in r.tests if t["issue"].key != CORS_REFLECT.key]  # covered by the High finding
            else:
                r.add(CORS_REFLECT, r"^access-control-allow-origin:")
        o2 = ctx.run(f"curl -sk -m 20 -D - -o /dev/null -H 'Origin: null' {url}").output
        r.tested(CORS_NULL, r"^access-control-allow-origin:")
        if re.search(r"^access-control-allow-origin:\s*null", o2, re.I | re.M):
            r.add(CORS_NULL, r"^access-control-allow-origin:\s*null")


SENSITIVE = re.compile(r"(\.git|\.env|\.svn|\.DS_Store|backup|\.bak|\.old|\.sql|\.zip|\.tar|phpinfo|server-status|"
                       r"server-info|web\.config|wp-config|swagger|api-docs|actuator|\.htpasswd|config\.php|elmah|trace\.axd)", re.I)
DIR_FOUND = issue(
    "dir_found", "Accessible Directories / Files Discovered (Content Discovery)", "Info", 0.0,
    "Directory brute-forcing found accessible paths. Review each for sensitive content or administrative "
    "interfaces.",
    "Remove unnecessary files and directories and restrict administrative interfaces.", manual=True)
DIR_SENSITIVE = issue(
    "dir_sensitive", "Potentially Sensitive Files Exposed", "Medium", 5.3,
    "Content discovery found paths that commonly contain sensitive information (source control metadata, "
    "backups, configuration files, debug/status pages, API documentation).",
    "Remove the files from the web root or block access to them, and rotate any exposed secrets.", manual=True)


def _lenient_openssl_conf() -> str:
    """OpenSSL config that lets dirsearch talk to legacy TLS (weak keys / old protocols), like curl -k."""
    import tempfile
    path = os.path.join(tempfile.gettempdir(), "pieva_openssl_lenient.cnf")
    if not os.path.exists(path):
        with open(path, "w") as fh:
            fh.write("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\n"
                     "system_default = system_default_sect\n[system_default_sect]\nCipherString = DEFAULT@SECLEVEL=0\n"
                     "MinProtocol = TLSv1\n")
    return path


LISTING_RE = r"(<title>Index of|Directory Listing For|\[To Parent Directory\]|Parent Directory</a>)"


@register
class DirsearchCheck(Check):
    name = "dirsearch"
    title = "Directory / file discovery (dirsearch) + directory listing on found folders"
    ports = WEB_PORTS
    tools = ("curl",)          # dirsearch preferred; built-in curl discovery is the fallback
    category = "web"

    def match(self, svc, settings):
        if settings.dirsearch_ports:
            return svc.proto == "tcp" and svc.port in settings.dirsearch_ports
        return is_web(svc, settings)

    def run(self, ctx, svc):
        r = ctx.result
        url = http_url(svc)
        wl = f" -w {ctx.settings.wordlist}" if ctx.settings.wordlist else ""
        ua = f" --user-agent '{ctx.ua_arg}'" if ctx.ua_arg else ""
        polite = " -t 5 --delay=0.1" if ctx.settings.soc else " -t 25"
        hits = None
        if ctx.tool("dirsearch"):
            out = ctx.run(f"dirsearch -u {url} -q --no-color -i 200,301,302,401,403 --exclude-sizes=0B{polite}{ua} "
                          f"--max-time={ctx.settings.dirsearch_time}{wl}", timeout=ctx.settings.dirsearch_time + 60, env_extra={"OPENSSL_CONF": _lenient_openssl_conf()}).output
            failed = re.search(r"(SSL certificate verification failed|Connection refused|Couldn't resolve|Failed to establish|"
                               r"Max retries exceeded|Error with the target)", out, re.I) and \
                not re.search(r"^\[?[\d:]*\]?\s*\d{3}\s+-", out, re.M)
            if failed:
                ctx.note("dirsearch could not connect (" + out.strip().splitlines()[-1][:120] + ") - used built-in curl discovery")
                r.steps.pop()
            else:
                hits = re.findall(r"^\[?[\d:]*\]?\s*(200|301|302|401|403)\s+-\s+(\S+)\s+-\s+(\S+)", out, re.M)
        if hits is None:
            hits = self._curl_discovery(ctx, url)
            if hits is None:
                return ctx.fail("No HTTP response for content discovery")
        r.tested(DIR_SENSITIVE, r"^(\[?[\d:]*\]?\s*)?(200|301|302)\s")
        if hits:
            ok = [(code, size, path) for code, size, path in hits if code in ("200", "301", "302")]
            paths = [p for _, _, p in ok]
            sens = [p for code, _, p in ok if code == "200" and SENSITIVE.search(p)]
            if sens:
                r.add(DIR_SENSITIVE, *[re.escape(p) for p in sens[:30]], detail=", ".join(sens[:30]))
            if paths:
                r.add(DIR_FOUND, r"^(\[?[\d:]*\]?\s*)?(200|301|302)\s", detail=f"{len(paths)} paths: " + ", ".join(paths[:40]))
            # directory listing: every discovered folder (200 on '/', or 301/302 -> folder) is requested and checked
            dirs = []
            for code, _, p in ok:
                full = p if p.startswith("http") else url.rstrip("/") + "/" + p.lstrip("/")
                full = full.split(" ")[0]
                if code == "200" and full.endswith("/"):
                    dirs.append(full)
                elif code in ("301", "302") and not re.search(r"\.[a-z0-9]{1,5}$", full, re.I):
                    dirs.append(full.rstrip("/") + "/")
            dirs = list(dict.fromkeys(dirs))[:15]
            listed = []
            for d in dirs:
                o = ctx.sh(f"curl -sk -m 15 '{d}' | grep -iE '<title>Index of|Directory Listing For|Parent Directory'",
                           timeout=30).output
                if re.search(LISTING_RE, o, re.I):
                    listed.append(d)
                    r.add(HTTP_DIRLIST, LISTING_RE, detail=d)
                else:
                    r.steps.pop()          # keep evidence focused on folders that do list
            if dirs and not listed:
                r.tested(HTTP_DIRLIST)

    @staticmethod
    def _curl_discovery(ctx, url):
        """Fallback content discovery: real curl loop over PieVa's wordlist (works with any TLS curl -k accepts)."""
        wl = ctx.settings.wordlist or os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "web_paths.txt")
        base = url.rstrip("/")
        probe = ctx.run(f"curl -sk -m 10 -o /dev/null -w '%{{http_code}} %{{size_download}}' '{base}/pieva-{os.getpid()}-nf'",
                        record=False).output.strip().split()
        if not probe or probe[0] == "000":
            return None
        junk_code, junk_size = probe[0], int(probe[1]) if len(probe) > 1 and probe[1].isdigit() else -1
        delay = "; sleep 0.1" if ctx.settings.soc else ""
        out = ctx.sh(f"while read p; do curl -sk -m 10 -o /dev/null -w \"%{{http_code}} %{{size_download}}B {base}/$p\\n\" "
                     f"\"{base}/$p\"{delay}; done < {wl} | grep -E '^(200|301|302|401|403) '", timeout=1800).output
        hits = []
        for m in re.finditer(r"^(200|301|302|401|403)\s+(\d+)B\s+(\S+)", out, re.M):
            code, size, path = m.group(1), int(m.group(2)), m.group(3)
            if code == junk_code and abs(size - junk_size) <= 32:
                continue                      # soft-404 / catch-all response
            hits.append((code, f"{size}B", path))
        return hits


NIKTO = issue(
    "nikto", "Nikto Web Server Findings (Review Required)", "Info", 0.0,
    "Nikto reported potential issues on the web server. Each item must be manually validated.",
    "Validate each item; fix confirmed misconfigurations and remove unnecessary files.", manual=True)


@register
class NiktoCheck(Check):
    name = "nikto"
    title = "Nikto web server scan [heavy]"
    ports = WEB_PORTS
    tools = ("nikto",)
    heavy = True
    category = "web"

    def match(self, svc, settings):
        return is_web(svc, settings)

    def run(self, ctx, svc):
        url = http_url(svc)
        ua = f" -useragent '{ctx.ua_arg}'" if ctx.ua_arg else ""
        out = ctx.run(f"nikto -h {url} -nointeractive -ask no -maxtime 900s{ua}", timeout=960).output
        items = [ln[2:].strip() for ln in out.splitlines() if ln.startswith("+ ") and not re.match(
            r"\+ (Target |Start Time|End Time|Server:|\d+ host|\d+ requests|Scan terminated|SSL Info|Platform)", ln)]
        if items:
            ctx.result.add(NIKTO, r"^\+ (?!Target|Start Time|End Time|Server:|\d+ host)", detail=" | ".join(items[:25]))


SEV_CVSS = {"critical": ("Critical", 9.0), "high": ("High", 7.5), "medium": ("Medium", 5.3),
            "low": ("Low", 3.1), "info": ("Info", 0.0), "unknown": ("Info", 0.0)}


@register
class NucleiCheck(Check):
    name = "nuclei"
    title = "Nuclei CVE / misconfiguration templates [heavy]"
    ports = WEB_PORTS
    tools = ("nuclei",)
    heavy = True
    category = "web"

    def match(self, svc, settings):
        return is_web(svc, settings)

    def run(self, ctx, svc):
        url = http_url(svc)
        ua = f" -H 'User-Agent: {ctx.ua_arg}'" if ctx.ua_arg else ""
        rl = 10 if ctx.settings.soc else 50
        out = ctx.run(f"nuclei -u {url} -nc -silent -severity {ctx.settings.nuclei_severity} -timeout 10 -rl {rl}{ua} "
                      f"-duc", timeout=1800).output
        for m in re.finditer(r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(.*)$", out, re.M):
            tid, proto, sev, where, extra = m.groups()
            sevname, cvss = SEV_CVSS.get(sev.lower(), ("Info", 0.0))
            title = f"Nuclei: {tid}"
            iss = Issue(f"nuclei_{tid}", title, sevname, cvss,
                        f"Nuclei template '{tid}' ({proto}) matched at {where}.{(' ' + extra.strip()) if extra.strip() else ''}",
                        "Review the template details (nuclei -id {0} -tl) and apply the vendor fix or configuration change.".format(tid),
                        manual=sevname in ("Info",))
            ctx.result.add(iss, re.escape(f"[{tid}]"), detail=f"{where}{extra}")


@register
class VulnersCheck(Check):
    name = "cve"
    title = "Service version CVE lookup (nmap vulners) [heavy]"
    heavy = True
    per_host = True
    tools = ("nmap",)

    def match(self, svc, settings):
        return svc.proto == "tcp"

    def run(self, ctx, svcs):
        ports = ",".join(str(s.port) for s in svcs)
        out = ctx.run(f"nmap -Pn -n -sV --script vulners --script-args mincvss=7.0 -p {ports} {ctx.target}",
                      timeout=900).output
        cur_port, cur_svc = None, ""
        found = {}
        for line in out.splitlines():
            pm = re.match(r"^(\d+)/tcp\s+open\s+(\S+)\s*(.*)$", line)
            if pm:
                cur_port, cur_svc = int(pm.group(1)), (pm.group(3) or pm.group(2)).strip()
                continue
            cm = re.match(r"^\|\s+(CVE-\d+-\d+)\s+(\d+(?:\.\d+)?)\s", line)
            if cm and cur_port:
                found.setdefault((cur_port, cur_svc), []).append((cm.group(1), float(cm.group(2))))
        for (port, prod), cves in found.items():
            top = max(c for _, c in cves)
            sev = "Critical" if top >= 9 else "High" if top >= 7 else "Medium"
            iss = Issue(f"cve_{port}", f"Outdated Software With Known CVEs (port {port}: {prod[:60]})", sev, top,
                        f"The version banner of {prod} on port {port} matches {len(cves)} CVEs with CVSS >= 7.0. "
                        "Version-based detection can be affected by vendor backports; confirm patch level.",
                        "Upgrade the affected software to the latest supported version.", manual=True)
            ctx.result.add(iss, r"^\|\s+CVE-\d+-\d+\s+(9|10|[7-8])\.", detail=", ".join(c for c, _ in sorted(cves, key=lambda x: -x[1])[:10]))
