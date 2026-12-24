#Requires -Version 5.1
<#
.SYNOPSIS
    PieVa for PowerShell - agentless network Vulnerability Assessment for Windows jump boxes.
    No installation, no admin rights: uses only built-in PowerShell / .NET (and curl.exe / nslookup when present).
    Also runs on Kali/Linux with PowerShell 7 (pwsh). Output is compatible with the Kali edition of PieVa.

.EXAMPLE
    .\pieva.ps1 -Target 10.10.10.0/24
.EXAMPLE
    .\pieva.ps1 -TargetFile .\scope.txt -Engagement ENG-2026-001 -Project "ACME Corp" -Window 22:00-06:00
.EXAMPLE
    .\pieva.ps1 -Target 10.0.0.5,10.0.0.6 -Ports 1-1024 -Fast
.EXAMPLE
    .\pieva.ps1 -TargetFile .\scope.txt -Ports checks      # only the ports PieVa's checks test (fastest)
.NOTES
    Author : Root200X  (https://github.com/Root200X/pieva)
    For authorised security testing only.
    If script execution is blocked:  powershell -ExecutionPolicy Bypass -File .\pieva.ps1 -Target ...
#>
[CmdletBinding()]
param(
    [string[]]$Target,
    [string]$TargetFile,
    [string]$Ports = 'all',
    [string]$Checks = 'all',
    [switch]$Fast,
    [string]$Engagement = '',
    [string]$Project = '',
    [string]$Window = '',
    [string]$OutDir = '.\pieva_results',
    [int]$Timeout = 3000,
    [int]$Workers = 0,
    [switch]$NoPng,
    [switch]$NoSafePng,
    [switch]$NoUdp,
    [string]$ClockFormat = 'HH:mm',
    [string]$Prompt = '',
    [string]$Wordlist = '',
    [ValidateSet('', 'powershell', 'kali')][string]$Style = '',
    [ValidateSet('ask', 'powershell', 'kali')][string]$Mode = 'ask',
    [switch]$NoPing,
    [switch]$PingOnly,
    [switch]$ListChecks,
    [string]$InternalDirsearch = '',
    [string]$InternalOut = '',
    [string]$InternalLog = ''
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'Continue'
$PieVaVersion = '1.9.0'
$PieVaAuthor  = 'Root200X'
# ports PieVa's checks test (-Ports checks = fastest coverage); generated from the Kali edition's check registry
$Script:CheckPorts = @(21, 22, 23, 25, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 512, 513, 514, 587, 636, 853, 873, 989, 990, 992, 993, 994, 995, 1433, 1521, 1526, 2049, 2222, 2323, 2375, 2376, 2379, 2525, 3000, 3268, 3269, 3306, 3389, 4443, 5000, 5061, 5432, 5800, 5900, 5901, 5902, 5984, 5985, 5986, 6000, 6001, 6379, 6443, 6984, 7001, 7443, 8000, 8008, 8080, 8081, 8088, 8443, 8834, 8888, 9000, 9090, 9200, 9443, 10250, 10255, 10443, 11211, 27017, 27018, 47001)
$Script:OnWindows = ($env:OS -eq 'Windows_NT')
$Script:RxOpt = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Multiline'
$Script:Latin1 = [Text.Encoding]::GetEncoding(28591)

$Catalog = @{
  'banner_version' = [ordered]@{ key='banner_version'; title='Service Banner Version Disclosure'; severity='Low'; cvss=[double]2.6; description='The service banner discloses the software name and version, which helps attackers identify applicable exploits.'; remediation='Configure the service to display a generic banner and keep the software up to date.'; manual=$false }
  'cors_null' = [ordered]@{ key='cors_null'; title='CORS Misconfiguration: ''null'' Origin Trusted'; severity='Medium'; cvss=[double]5.3; description='The server trusts the ''null'' origin, which can be sent from sandboxed iframes and local files controlled by an attacker.'; remediation='Remove ''null'' from the allowed origins list.'; manual=$false }
  'cors_reflect' = [ordered]@{ key='cors_reflect'; title='CORS Misconfiguration: Arbitrary Origin Reflected'; severity='Medium'; cvss=[double]5.3; description='The server reflects any Origin in Access-Control-Allow-Origin, allowing any website to read responses that do not require cookies (e.g. token-based or internal APIs).'; remediation='Validate Origin against a strict allow-list of trusted domains.'; manual=$false }
  'cors_reflect_cred' = [ordered]@{ key='cors_reflect_cred'; title='CORS Misconfiguration: Arbitrary Origin Reflected With Credentials'; severity='High'; cvss=[double]8.1; description='The server reflects any Origin in Access-Control-Allow-Origin and sets Access-Control-Allow-Credentials: true, allowing malicious sites to read authenticated responses on behalf of victims.'; remediation='Validate Origin against a strict allow-list; never reflect arbitrary origins when credentials are allowed.'; manual=$false }
  'couch_open' = [ordered]@{ key='couch_open'; title='CouchDB Database Listing Without Authentication'; severity='High'; cvss=[double]7.5; description='CouchDB allows unauthenticated users to list databases (admin party / weak security objects).'; remediation='Create admin users, require valid_user, and restrict TCP/5984.'; manual=$false }
  'db_version' = [ordered]@{ key='db_version'; title='Database Service Version Disclosure'; severity='Low'; cvss=[double]3.7; description='The database service discloses its product and version to unauthenticated clients and is reachable from the tested network segment.'; remediation='Restrict database ports to application servers only and keep the database patched.'; manual=$false }
  'dir_found' = [ordered]@{ key='dir_found'; title='Accessible Directories / Files Discovered (Content Discovery)'; severity='Info'; cvss=[double]0.0; description='Directory brute-forcing found accessible paths. Review each for sensitive content or administrative interfaces.'; remediation='Remove unnecessary files and directories and restrict administrative interfaces.'; manual=$true }
  'dir_sensitive' = [ordered]@{ key='dir_sensitive'; title='Potentially Sensitive Files Exposed'; severity='Medium'; cvss=[double]5.3; description='Content discovery found paths that commonly contain sensitive information (source control metadata, backups, configuration files, debug/status pages, API documentation).'; remediation='Remove the files from the web root or block access to them, and rotate any exposed secrets.'; manual=$true }
  'dns_axfr' = [ordered]@{ key='dns_axfr'; title='DNS Zone Transfer (AXFR) Allowed'; severity='High'; cvss=[double]7.5; description='The DNS server allows zone transfers to arbitrary clients, disclosing every record in the zone.'; remediation='Restrict AXFR to authorised secondary name servers (allow-transfer).'; manual=$false }
  'dns_recursion' = [ordered]@{ key='dns_recursion'; title='DNS Server Recursive Query Enabled (Open Resolver)'; severity='Medium'; cvss=[double]5.3; description='The DNS server performs recursive lookups for arbitrary clients. Open resolvers are abused for DNS amplification DDoS and cache poisoning.'; remediation='Disable recursion or restrict it to internal client networks (allow-recursion { trusted; }).'; manual=$false }
  'dns_version' = [ordered]@{ key='dns_version'; title='DNS Server Version Disclosure (version.bind)'; severity='Low'; cvss=[double]3.7; description='The DNS server returns its software version for CHAOS TXT version.bind queries.'; remediation='Hide the version string (BIND: version "not disclosed"; Windows: not applicable).'; manual=$false }
  'docker_api' = [ordered]@{ key='docker_api'; title='Docker Remote API Exposed Without Authentication'; severity='Critical'; cvss=[double]10.0; description='The Docker Engine API is reachable without TLS client authentication, allowing anyone to run privileged containers and take over the host.'; remediation='Disable the TCP socket or protect it with mutual TLS (--tlsverify), and firewall ports 2375/2376.'; manual=$false }
  'es_noauth' = [ordered]@{ key='es_noauth'; title='Elasticsearch Cluster Without Authentication'; severity='High'; cvss=[double]8.6; description='The Elasticsearch REST API is reachable without credentials, exposing all indices and cluster settings.'; remediation='Enable X-Pack security (xpack.security.enabled: true) and restrict TCP/9200.'; manual=$false }
  'etcd_open' = [ordered]@{ key='etcd_open'; title='etcd Key-Value Store Exposed Without Authentication'; severity='Critical'; cvss=[double]9.8; description='The etcd API is accessible without client certificate authentication, exposing all cluster secrets.'; remediation='Require client certificate auth (--client-cert-auth) and restrict TCP/2379 to control-plane nodes.'; manual=$false }
  'ftp_anon' = [ordered]@{ key='ftp_anon'; title='Anonymous FTP Login Allowed'; severity='Medium'; cvss=[double]5.3; description='The FTP server allows anonymous login, potentially exposing files and, if writable, allowing upload of malicious content.'; remediation='Disable anonymous access (anonymous_enable=NO) unless strictly required, and never allow anonymous write.'; manual=$false }
  'ftp_anon_write' = [ordered]@{ key='ftp_anon_write'; title='Anonymous FTP Write Access'; severity='High'; cvss=[double]8.2; description='Anonymous users can write to the FTP server, allowing malware hosting or tampering with content.'; remediation='Remove write permissions for anonymous users and disable anonymous login.'; manual=$false }
  'ftp_cleartext' = [ordered]@{ key='ftp_cleartext'; title='FTP Service Allows Cleartext Authentication'; severity='Medium'; cvss=[double]4.8; description='The FTP service does not support or enforce TLS (AUTH TLS), so credentials and data are transmitted in cleartext.'; remediation='Replace FTP with SFTP/FTPS and require TLS for both control and data channels.'; manual=$false }
  'http_cleartext_login' = [ordered]@{ key='http_cleartext_login'; title='Login Form Served Over Unencrypted HTTP'; severity='Medium'; cvss=[double]5.9; description='A page containing a password field is served over plain HTTP, so credentials can be intercepted.'; remediation='Serve the application only over HTTPS and redirect all HTTP requests to HTTPS with HSTS.'; manual=$false }
  'http_clickjacking' = [ordered]@{ key='http_clickjacking'; title='Clickjacking (Missing X-Frame-Options / CSP frame-ancestors)'; severity='Medium'; cvss=[double]4.3; description='The page can be embedded in a frame on any origin, allowing UI-redress attacks that trick users into performing actions.'; remediation='Send ''X-Frame-Options: DENY'' (or SAMEORIGIN) and/or ''Content-Security-Policy: frame-ancestors ''self''''.'; manual=$false }
  'http_cookie_flags' = [ordered]@{ key='http_cookie_flags'; title='Cookies Without Secure / HttpOnly / SameSite Flags'; severity='Low'; cvss=[double]3.1; description='One or more cookies are set without the Secure, HttpOnly or SameSite attributes, increasing exposure to theft via XSS, sniffing or CSRF.'; remediation='Set Secure, HttpOnly and SameSite=Lax/Strict on all session cookies.'; manual=$false }
  'http_dirlisting' = [ordered]@{ key='http_dirlisting'; title='Directory Listing Enabled'; severity='Medium'; cvss=[double]5.3; description='The web server returns automatic directory indexes, exposing file names and potentially sensitive files.'; remediation='Disable directory browsing (Options -Indexes, autoindex off, IIS directoryBrowse enabled=false).'; manual=$false }
  'http_host_injection' = [ordered]@{ key='http_host_injection'; title='Host Header Injection'; severity='Medium'; cvss=[double]5.4; description='The application reflects an attacker-controlled Host header in redirects or page content, which can enable password-reset poisoning, cache poisoning and phishing.'; remediation='Validate the Host header against an allow-list and build absolute URLs from server-side configuration.'; manual=$false }
  'http_hsts' = [ordered]@{ key='http_hsts'; title='HTTP Strict Transport Security (HSTS) Not Enforced'; severity='Low'; cvss=[double]3.7; description='The HTTPS service does not send a Strict-Transport-Security header, so browsers may be downgraded to HTTP by a man-in-the-middle (SSL stripping).'; remediation='Send ''Strict-Transport-Security: max-age=31536000; includeSubDomains'' on all HTTPS responses.'; manual=$false }
  'http_methods' = [ordered]@{ key='http_methods'; title='Potentially Dangerous HTTP Methods Allowed (PUT/DELETE/WebDAV)'; severity='Medium'; cvss=[double]5.3; description='The server advertises PUT, DELETE or WebDAV methods. If not properly restricted these may allow file upload or deletion.'; remediation='Disable unused HTTP methods and WebDAV; restrict state-changing methods to authenticated users.'; manual=$true }
  'http_sec_headers' = [ordered]@{ key='http_sec_headers'; title='Missing HTTP Security Headers'; severity='Low'; cvss=[double]3.1; description='Recommended security headers are missing from HTTP responses, reducing browser-side defences against XSS, MIME sniffing and information leakage.'; remediation='Add Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and Permissions-Policy headers.'; manual=$false }
  'http_server_version' = [ordered]@{ key='http_server_version'; title='Web Server Version Disclosure'; severity='Low'; cvss=[double]3.7; description='HTTP response headers (Server, X-Powered-By, X-AspNet-Version) disclose the web server or framework version.'; remediation='Suppress version details (ServerTokens Prod, server_tokens off, removeServerHeader, remove X-Powered-By).'; manual=$false }
  'http_trace' = [ordered]@{ key='http_trace'; title='HTTP TRACE Method Enabled (Cross-Site Tracing)'; severity='Low'; cvss=[double]3.7; description='The web server responds to TRACE requests by echoing the request, which can expose HttpOnly cookies or credentials in some attack scenarios (XST).'; remediation='Disable TRACE (Apache: TraceEnable off; IIS: request filtering verbs).'; manual=$false }
  'ipmi_cipher0' = [ordered]@{ key='ipmi_cipher0'; title='IPMI 2.0 Cipher Suite Zero Authentication Bypass'; severity='High'; cvss=[double]8.8; description='The BMC accepts IPMI cipher suite 0, allowing authentication with any password for a valid user.'; remediation='Disable cipher 0 on the BMC, update firmware, and isolate BMC interfaces on a management VLAN.'; manual=$false }
  'ipmi_rakp' = [ordered]@{ key='ipmi_rakp'; title='IPMI 2.0 RAKP Remote Password Hash Retrieval'; severity='Medium'; cvss=[double]6.5; description='IPMI 2.0 RAKP lets an unauthenticated attacker retrieve a salted password hash for any valid BMC user and crack it offline.'; remediation='Restrict UDP/623 to a dedicated management network and use long, random BMC passwords.'; manual=$false }
  'k8s_anon' = [ordered]@{ key='k8s_anon'; title='Kubernetes API Server Allows Anonymous Access to Resources'; severity='Critical'; cvss=[double]9.8; description='The Kubernetes API server grants anonymous users access to cluster resources.'; remediation='Disable anonymous auth (--anonymous-auth=false) or remove RBAC bindings for system:anonymous.'; manual=$false }
  'k8s_version' = [ordered]@{ key='k8s_version'; title='Kubernetes API Version Disclosure'; severity='Low'; cvss=[double]5.3; description='The /version endpoint discloses the Kubernetes version to unauthenticated users.'; remediation='Restrict API server exposure to trusted networks and keep the cluster up to date.'; manual=$false }
  'krb_userenum' = [ordered]@{ key='krb_userenum'; title='Kerberos Username Enumeration'; severity='Low'; cvss=[double]5.3; description='The KDC responds differently to valid and invalid principals, allowing usernames to be enumerated without authentication. Accounts without pre-authentication may also be AS-REP roastable.'; remediation='This is inherent to Kerberos; monitor event 4768/4771 for enumeration, ensure all accounts require pre-authentication and enforce strong passwords.'; manual=$true }
  'kubelet_anon' = [ordered]@{ key='kubelet_anon'; title='Kubelet API Allows Unauthenticated Access'; severity='Critical'; cvss=[double]9.8; description='The kubelet API returns pod information without authentication; the same access often allows command execution inside containers (/run, /exec).'; remediation='Set --anonymous-auth=false and --authorization-mode=Webhook on every kubelet; disable the read-only port 10255.'; manual=$false }
  'ldap_anon' = [ordered]@{ key='ldap_anon'; title='LDAP Anonymous Bind Allows Directory Read Access'; severity='High'; cvss=[double]7.5; description='The directory accepts anonymous binds and returns directory objects, disclosing users, groups and other sensitive information without credentials.'; remediation='Disable anonymous binds (dsHeuristics on AD, olcDisallows bind_anon on OpenLDAP) and restrict ACLs.'; manual=$false }
  'ldap_signing' = [ordered]@{ key='ldap_signing'; title='LDAP Signing Not Required'; severity='Medium'; cvss=[double]5.9; description='The domain controller accepts simple binds over unsigned/unencrypted LDAP, enabling LDAP relay and credential interception.'; remediation='Set ''Domain controller: LDAP server signing requirements'' to ''Require signing'' and enable LDAP channel binding.'; manual=$false }
  'mail_cleartext' = [ordered]@{ key='mail_cleartext'; title='Cleartext POP3/IMAP Service Without STARTTLS'; severity='Medium'; cvss=[double]4.8; description='The mailbox service does not offer STARTTLS/STLS, so user credentials and mail content are sent in cleartext.'; remediation='Enable STARTTLS/STLS, disable plaintext logins without TLS, or use only IMAPS (993) / POP3S (995).'; manual=$false }
  'mail_plain_login' = [ordered]@{ key='mail_plain_login'; title='POP3/IMAP Allows Plaintext Login Before STARTTLS'; severity='Low'; cvss=[double]3.7; description='The service supports STARTTLS but still allows authentication before TLS is negotiated.'; remediation='Set disable_plaintext_auth = yes (Dovecot) or equivalent.'; manual=$true }
  'memcached_open' = [ordered]@{ key='memcached_open'; title='Memcached Exposed Without Authentication'; severity='High'; cvss=[double]7.5; description='Memcached responds to unauthenticated commands, disclosing cached data and enabling UDP amplification DDoS (when UDP is enabled).'; remediation='Bind memcached to localhost, disable UDP (-U 0) and enable SASL if remote access is needed.'; manual=$false }
  'mongo_noauth' = [ordered]@{ key='mongo_noauth'; title='MongoDB Without Authentication'; severity='Critical'; cvss=[double]9.8; description='The MongoDB instance allows unauthenticated users to list and read databases.'; remediation='Enable authorization (security.authorization: enabled), bind to trusted interfaces.'; manual=$false }
  'mssql_empty' = [ordered]@{ key='mssql_empty'; title='Microsoft SQL Server ''sa'' Account With Empty Password'; severity='Critical'; cvss=[double]9.8; description='The SQL Server allows login as ''sa'' with an empty password, giving full database and likely OS command execution (xp_cmdshell).'; remediation='Set a strong password for ''sa'' or disable the account and use Windows authentication.'; manual=$false }
  'mssql_eol' = [ordered]@{ key='mssql_eol'; title='Unsupported Microsoft SQL Server Version'; severity='High'; cvss=[double]7.5; description='The SQL Server version is past Microsoft end of support and no longer receives security updates.'; remediation='Upgrade to a supported SQL Server release (2019 or later).'; manual=$false }
  'mssql_info' = [ordered]@{ key='mssql_info'; title='Microsoft SQL Server Version / Instance Information Disclosure'; severity='Low'; cvss=[double]5.3; description='The SQL Server discloses its version, instance name and related details to unauthenticated users.'; remediation='Restrict TCP/1433 and UDP/1434 to application servers; hide the instance (HideInstance) where possible.'; manual=$false }
  'mysql_empty' = [ordered]@{ key='mysql_empty'; title='MySQL/MariaDB Account With Empty Password'; severity='Critical'; cvss=[double]9.8; description='A MySQL account (e.g. root) accepts an empty password from the network, giving full database access.'; remediation='Set strong passwords on all accounts, remove anonymous users and bind MySQL to trusted interfaces.'; manual=$false }
  'nfs_exports' = [ordered]@{ key='nfs_exports'; title='NFS Export List Disclosure'; severity='Low'; cvss=[double]5.3; description='The NFS server discloses its export list to unauthenticated clients.'; remediation='Restrict mountd/rpcbind access to authorised clients with firewall rules.'; manual=$true }
  'nfs_world' = [ordered]@{ key='nfs_world'; title='NFS Share Exported to Everyone'; severity='High'; cvss=[double]7.5; description='One or more NFS exports are accessible to any host (*), allowing unauthenticated users to mount and read or modify files (and often escalate privileges via root_squash misconfiguration).'; remediation='Restrict exports to specific client IPs, enable root_squash, and use NFSv4 with Kerberos (sec=krb5p).'; manual=$false }
  'nikto' = [ordered]@{ key='nikto'; title='Nikto Web Server Findings (Review Required)'; severity='Info'; cvss=[double]0.0; description='Nikto reported potential issues on the web server. Each item must be manually validated.'; remediation='Validate each item; fix confirmed misconfigurations and remove unnecessary files.'; manual=$true }
  'ntlm_info' = [ordered]@{ key='ntlm_info'; title='Internal Domain / Host Information Disclosure via NTLM'; severity='Low'; cvss=[double]5.3; description='The service returns an NTLM challenge revealing the internal NetBIOS/DNS domain name, host name and OS build without authentication.'; remediation='Restrict access to the service; where possible disable NTLM authentication on internet-facing endpoints.'; manual=$false }
  'ntp_info' = [ordered]@{ key='ntp_info'; title='NTP Mode 6 Query Information Disclosure'; severity='Low'; cvss=[double]3.7; description='The NTP server responds to mode 6 (readvar) queries, disclosing its version, OS and configuration.'; remediation='Add ''restrict default noquery'' to ntp.conf.'; manual=$false }
  'ntp_monlist' = [ordered]@{ key='ntp_monlist'; title='NTP monlist Command Enabled (DDoS Amplification)'; severity='Medium'; cvss=[double]5.3; description='The NTP server answers mode 7 monlist requests, which can be abused for large DDoS amplification and discloses recent client IPs.'; remediation='Upgrade ntpd to 4.2.7p26+ or add ''disable monitor'' / ''restrict default noquery''.'; manual=$false }
  'oracle_tns' = [ordered]@{ key='oracle_tns'; title='Oracle TNS Listener Version Disclosure'; severity='Low'; cvss=[double]5.3; description='The Oracle TNS listener discloses its version; older listeners may also be affected by TNS Poison (CVE-2012-1675) and SID enumeration.'; remediation='Restrict TCP/1521, set VALID_NODE_CHECKING_REGISTRATION and keep Oracle patched (CPU).'; manual=$false }
  'pg_trust' = [ordered]@{ key='pg_trust'; title='PostgreSQL Accepts Login Without Password (trust auth)'; severity='Critical'; cvss=[double]9.8; description='The PostgreSQL server allows the ''postgres'' superuser to log in from the network without a password (trust authentication), giving full control and OS command execution (COPY ... PROGRAM).'; remediation='Change pg_hba.conf to scram-sha-256 for all remote entries and restrict listen_addresses.'; manual=$false }
  'rdp_ms12_020' = [ordered]@{ key='rdp_ms12_020'; title='Microsoft RDP Remote Code Execution (MS12-020)'; severity='Critical'; cvss=[double]9.3; description='The host is vulnerable to MS12-020, which allows remote code execution or denial of service via RDP.'; remediation='Apply Microsoft security update MS12-020 and enforce NLA.'; manual=$false }
  'rdp_nla' = [ordered]@{ key='rdp_nla'; title='Remote Desktop Network Level Authentication (NLA) Not Enforced'; severity='Medium'; cvss=[double]5.3; description='The RDP service accepts connections that do not use NLA/CredSSP, exposing the login screen before authentication and increasing exposure to brute force and pre-auth vulnerabilities (e.g. BlueKeep).'; remediation='Enable ''Require user authentication for remote connections by using Network Level Authentication''.'; manual=$false }
  'rdp_weak_enc' = [ordered]@{ key='rdp_weak_enc'; title='Remote Desktop Weak Encryption Level Supported'; severity='Medium'; cvss=[double]4.3; description='The RDP service supports Standard RDP Security with 40/56-bit RC4 or ''Client Compatible'' encryption, which is vulnerable to man-in-the-middle attacks.'; remediation='Set the security layer to SSL/TLS and the encryption level to High or FIPS Compliant.'; manual=$false }
  'redis_noauth' = [ordered]@{ key='redis_noauth'; title='Redis Server Without Authentication'; severity='Critical'; cvss=[double]9.8; description='The Redis server accepts commands without authentication, allowing data theft/modification and often remote code execution (CONFIG SET dir / MODULE LOAD, replication abuse).'; remediation='Enable requirepass/ACLs, enable protected-mode, bind to localhost or trusted interfaces.'; manual=$false }
  'rpc_efsr' = [ordered]@{ key='rpc_efsr'; title='MS-EFSR Interface Exposed (PetitPotam Coercion)'; severity='Medium'; cvss=[double]6.5; description='The Encrypting File System Remote protocol is reachable and may allow NTLM authentication coercion (PetitPotam) that can be relayed to AD CS or other services.'; remediation='Apply the latest Windows patches, enable EPA on AD CS, block MS-EFSR with RPC filters where not needed.'; manual=$true }
  'rpc_epm' = [ordered]@{ key='rpc_epm'; title='MSRPC Endpoint Mapper Anonymous Enumeration'; severity='Low'; cvss=[double]5.3; description='The RPC endpoint mapper can be queried without authentication, disclosing the RPC interfaces, named pipes and internal services running on the host.'; remediation='Restrict TCP/135 to management networks with host and network firewalls.'; manual=$false }
  'rpc_spooler' = [ordered]@{ key='rpc_spooler'; title='Print Spooler RPC Interface Exposed (MS-RPRN / PrinterBug)'; severity='Medium'; cvss=[double]6.5; description='The MS-RPRN print system interface is reachable. On domain controllers and servers this enables authentication coercion (PrinterBug) and, if unpatched, PrintNightmare.'; remediation='Disable the Print Spooler service on servers that do not need printing, especially domain controllers.'; manual=$true }
  'rpcbind' = [ordered]@{ key='rpcbind'; title='RPC Portmapper (rpcbind) Information Disclosure'; severity='Low'; cvss=[double]5.3; description='The portmapper lists registered RPC services and ports to unauthenticated users and can be abused for UDP amplification.'; remediation='Block TCP/UDP 111 from untrusted networks or disable rpcbind if not needed.'; manual=$false }
  'rservices' = [ordered]@{ key='rservices'; title='Legacy r-services (rlogin/rsh/rexec) Enabled'; severity='High'; cvss=[double]7.5; description='Legacy BSD r-services are exposed. They use cleartext and host-based trust that is trivially spoofed.'; remediation='Disable rlogin, rsh and rexec and use SSH.'; manual=$false }
  'rsync_anon' = [ordered]@{ key='rsync_anon'; title='Anonymous Rsync Module Access'; severity='High'; cvss=[double]7.5; description='One or more rsync modules can be read without authentication, exposing their files.'; remediation='Require authentication (auth users / secrets file) and restrict with ''hosts allow''.'; manual=$false }
  'rsync_list' = [ordered]@{ key='rsync_list'; title='Rsync Module Listing Without Authentication'; severity='Low'; cvss=[double]5.3; description='The rsync daemon lists its modules to unauthenticated users.'; remediation='Set ''list = false'' on modules and restrict access with ''hosts allow''.'; manual=$false }
  'sip_info' = [ordered]@{ key='sip_info'; title='SIP Service Information Disclosure'; severity='Low'; cvss=[double]5.3; description='The SIP service discloses its User-Agent/Server software and supported methods, assisting enumeration of extensions and toll fraud attacks.'; remediation='Hide the User-Agent/Server header and restrict SIP to trusted trunks/networks.'; manual=$false }
  'smb_ms17_010' = [ordered]@{ key='smb_ms17_010'; title='Microsoft SMBv1 Remote Code Execution (MS17-010 / EternalBlue)'; severity='Critical'; cvss=[double]9.8; description='The host is missing MS17-010 and is vulnerable to remote code execution over SMBv1.'; remediation='Apply MS17-010 immediately and disable SMBv1.'; manual=$false }
  'smb_null' = [ordered]@{ key='smb_null'; title='SMB Null Session / Anonymous Share Enumeration'; severity='Medium'; cvss=[double]5.3; description='Shares can be listed without authentication (null session), disclosing information that helps attackers map the environment.'; remediation='Set RestrictAnonymous / RestrictNullSessAccess, disable guest access and remove anonymous share permissions.'; manual=$false }
  'smb_signing' = [ordered]@{ key='smb_signing'; title='SMB Signing Not Required'; severity='Medium'; cvss=[double]5.3; description='The server does not require SMB message signing, allowing NTLM relay and man-in-the-middle attacks against SMB sessions.'; remediation='Enable ''Microsoft network server: Digitally sign communications (always)'' via Group Policy on all hosts.'; manual=$false }
  'smb_v1' = [ordered]@{ key='smb_v1'; title='SMBv1 Protocol Enabled'; severity='Medium'; cvss=[double]5.9; description='The server supports the legacy SMBv1 protocol, which lacks modern security protections and was the vector for WannaCry/NotPetya (EternalBlue).'; remediation='Disable SMBv1 on the server (Set-SmbServerConfiguration -EnableSMB1Protocol $false) and uninstall the feature.'; manual=$false }
  'smtp_auth_clear' = [ordered]@{ key='smtp_auth_clear'; title='SMTP AUTH PLAIN/LOGIN Offered Before STARTTLS'; severity='Medium'; cvss=[double]5.9; description='The server offers PLAIN/LOGIN authentication over an unencrypted session.'; remediation='Only advertise AUTH after STARTTLS (smtpd_tls_auth_only = yes).'; manual=$false }
  'smtp_notls' = [ordered]@{ key='smtp_notls'; title='SMTP Service Does Not Support STARTTLS'; severity='Medium'; cvss=[double]4.8; description='The mail server does not advertise STARTTLS, so mail and SMTP AUTH credentials travel in cleartext.'; remediation='Enable STARTTLS with a trusted certificate and require it for authentication.'; manual=$false }
  'smtp_relay' = [ordered]@{ key='smtp_relay'; title='SMTP Open Mail Relay'; severity='High'; cvss=[double]7.5; description='The mail server relays mail for arbitrary senders/recipients, enabling spam and phishing from your domain.'; remediation='Restrict relaying to authenticated users and internal networks only.'; manual=$false }
  'smtp_vrfy' = [ordered]@{ key='smtp_vrfy'; title='SMTP VRFY/EXPN Commands Enabled (User Enumeration)'; severity='Low'; cvss=[double]5.3; description='The mail server responds to VRFY/EXPN, allowing attackers to enumerate valid mailboxes.'; remediation='Disable VRFY and EXPN (Postfix: disable_vrfy_command = yes).'; manual=$false }
  'snmp_default' = [ordered]@{ key='snmp_default'; title='SNMP Agent Default / Weak Community String'; severity='High'; cvss=[double]7.5; description='The SNMP agent accepts a default or easily guessed community string, disclosing system configuration, interfaces, routes, processes and possibly allowing configuration changes (if read-write).'; remediation='Change community strings to long random values, use SNMPv3 with authPriv, and restrict SNMP by ACL.'; manual=$false }
  'ssh_banner' = [ordered]@{ key='ssh_banner'; title='SSH Server Version Disclosure'; severity='Low'; cvss=[double]2.6; description='The SSH banner discloses the exact server software and version, helping attackers select exploits.'; remediation='Where supported, minimise version information in the banner (e.g. DebianBanner no) and keep the server patched.'; manual=$false }
  'ssh_cve' = [ordered]@{ key='ssh_cve'; title='SSH Server Version With Known Vulnerabilities'; severity='Medium'; cvss=[double]6.5; description='The SSH server version reported in the banner is associated with publicly known CVEs. Vendors sometimes backport fixes, so confirm the actual patch level.'; remediation='Upgrade the SSH server to the latest vendor-supported release.'; manual=$true }
  'ssh_terrapin' = [ordered]@{ key='ssh_terrapin'; title='SSH Terrapin Prefix Truncation Weakness (CVE-2023-48795)'; severity='Medium'; cvss=[double]5.9; description='The server supports ChaCha20-Poly1305 or Encrypt-then-MAC modes without strict key exchange, allowing a man-in-the-middle to truncate the start of the secure channel.'; remediation='Upgrade the SSH server to a version supporting strict KEX (OpenSSH 9.6+) or disable chacha20-poly1305 and *-etm MACs.'; manual=$false }
  'ssh_warn_algos' = [ordered]@{ key='ssh_warn_algos'; title='SSH Server Supports Algorithms With Known Weaknesses (Warnings)'; severity='Low'; cvss=[double]2.6; description='ssh-audit reports algorithms with warnings (e.g. CBC ciphers, 1024-bit moduli, 64-bit tag MACs).'; remediation='Remove the algorithms flagged with [warn] from the server configuration.'; manual=$false }
  'ssh_weak_algos' = [ordered]@{ key='ssh_weak_algos'; title='SSH Weak Algorithms Supported'; severity='Medium'; cvss=[double]5.3; description='The SSH server supports weak key exchange, host key, encryption or MAC algorithms (e.g. SHA-1, CBC mode, small DH groups, arcfour) that reduce the security of the encrypted channel.'; remediation='Restrict KexAlgorithms, Ciphers, MACs and HostKeyAlgorithms in sshd_config to modern algorithms (curve25519-sha256, aes256-gcm@openssh.com, chacha20-poly1305@openssh.com, hmac-sha2-*-etm@openssh.com).'; manual=$false }
  'telnet' = [ordered]@{ key='telnet'; title='Unencrypted Telnet Service'; severity='Medium'; cvss=[double]6.5; description='A Telnet service is running. Telnet sends credentials and session data in cleartext and is a common brute-force target.'; remediation='Disable Telnet and use SSH instead.'; manual=$false }
  'tftp_open' = [ordered]@{ key='tftp_open'; title='TFTP Server Allows Unauthenticated File Retrieval'; severity='Medium'; cvss=[double]5.3; description='Files can be downloaded from the TFTP service without authentication; these often include device configurations or boot images with credentials.'; remediation='Disable TFTP if unused or restrict it to the hosts that need it.'; manual=$false }
  'tls_compression' = [ordered]@{ key='tls_compression'; title='TLS Compression Enabled (CRIME)'; severity='Low'; cvss=[double]3.7; description='TLS-level compression is enabled, which may allow the CRIME attack to recover secrets such as session cookies.'; remediation='Disable TLS compression.'; manual=$false }
  'tls_deprecated' = [ordered]@{ key='tls_deprecated'; title='Deprecated SSL/TLS Protocols Supported'; severity='Medium'; cvss=[double]5.9; description='The service accepts connections using deprecated protocols (SSLv2, SSLv3, TLS 1.0 and/or TLS 1.1) that are affected by known cryptographic weaknesses (POODLE, BEAST and similar).'; remediation='Disable SSLv2, SSLv3, TLS 1.0 and TLS 1.1. Allow only TLS 1.2 and TLS 1.3.'; manual=$false }
  'tls_expired' = [ordered]@{ key='tls_expired'; title='SSL Certificate Expired'; severity='Medium'; cvss=[double]5.3; description='The certificate presented by the service has expired, so clients cannot validate the server identity.'; remediation='Renew the certificate and install the new certificate and chain on the service.'; manual=$false }
  'tls_expiring' = [ordered]@{ key='tls_expiring'; title='SSL Certificate Expiring Within 30 Days'; severity='Low'; cvss=[double]3.1; description='The certificate presented by the service will expire within 30 days; once expired, clients will reject it.'; remediation='Renew the certificate before the expiry date and set up automated renewal/monitoring.'; manual=$false }
  'tls_heartbleed' = [ordered]@{ key='tls_heartbleed'; title='OpenSSL Heartbleed (CVE-2014-0160)'; severity='High'; cvss=[double]7.5; description='The service is vulnerable to Heartbleed, allowing remote memory disclosure including private keys and session data.'; remediation='Upgrade OpenSSL immediately, revoke and re-issue certificates and rotate credentials.'; manual=$false }
  'tls_mismatch' = [ordered]@{ key='tls_mismatch'; title='SSL Certificate Hostname Mismatch'; severity='Medium'; cvss=[double]5.3; description='The certificate common name / subject alternative names do not match the host name used to reach the service.'; remediation='Issue a certificate whose SAN list includes every host name used to access the service.'; manual=$false }
  'tls_reneg' = [ordered]@{ key='tls_reneg'; title='Insecure TLS Renegotiation Supported'; severity='Medium'; cvss=[double]4.3; description='The service supports insecure client-initiated renegotiation (CVE-2009-3555).'; remediation='Disable insecure renegotiation and enable RFC 5746 secure renegotiation only.'; manual=$false }
  'tls_untrusted' = [ordered]@{ key='tls_untrusted'; title='SSL Certificate Cannot Be Trusted (Self-Signed / Untrusted Chain)'; severity='Medium'; cvss=[double]6.5; description='The certificate is self-signed, signed by an unknown CA, or the chain is incomplete, which exposes users to man-in-the-middle attacks and trains them to accept certificate warnings.'; remediation='Install a certificate issued by a trusted CA together with the full intermediate chain.'; manual=$false }
  'tls_weak_ciphers' = [ordered]@{ key='tls_weak_ciphers'; title='Weak SSL/TLS Cipher Suites Supported'; severity='Medium'; cvss=[double]5.9; description='The service supports weak cipher suites (RC4, DES/3DES, NULL, EXPORT, anonymous, MD5 or keys below 128 bits) which may allow an attacker to decrypt or tamper with traffic (e.g. SWEET32, Bar Mitzvah).'; remediation='Remove weak cipher suites. Allow only AEAD suites such as AES-GCM and CHACHA20-POLY1305 with ECDHE key exchange.'; manual=$false }
  'tls_weak_dh' = [ordered]@{ key='tls_weak_dh'; title='Weak Diffie-Hellman Key Exchange (< 2048 bits)'; severity='Low'; cvss=[double]3.7; description='The service negotiates Diffie-Hellman groups smaller than 2048 bits (Logjam).'; remediation='Use DH parameters of at least 2048 bits or prefer ECDHE key exchange.'; manual=$false }
  'tls_weak_key' = [ordered]@{ key='tls_weak_key'; title='SSL Certificate with Weak Key or Signature'; severity='Medium'; cvss=[double]5.3; description='The certificate uses a public key shorter than 2048 bits or a weak signature algorithm (MD5/SHA-1).'; remediation='Re-issue the certificate with an RSA key of at least 2048 bits (or ECDSA P-256+) signed with SHA-256 or stronger.'; manual=$false }
  'vnc_exposed' = [ordered]@{ key='vnc_exposed'; title='VNC Service Exposed (Weak DES-based Authentication)'; severity='Medium'; cvss=[double]5.3; description='A VNC server is reachable. Classic VNC authentication uses 8-character DES challenge/response and is susceptible to brute force and interception.'; remediation='Restrict VNC to management networks, tunnel through SSH/VPN, and use strong passwords.'; manual=$true }
  'vnc_noauth' = [ordered]@{ key='vnc_noauth'; title='VNC Server Without Authentication'; severity='Critical'; cvss=[double]9.8; description='The VNC server allows connections with security type ''None'', giving full remote desktop control without credentials.'; remediation='Enable VNC authentication with a strong password, tunnel VNC over SSH/VPN and restrict access.'; manual=$false }
  'winrm_basic' = [ordered]@{ key='winrm_basic'; title='WinRM Basic Authentication Enabled Over HTTP'; severity='High'; cvss=[double]7.5; description='WinRM advertises Basic authentication over unencrypted HTTP, so credentials are sent in cleartext.'; remediation='Disable Basic authentication (winrm set winrm/config/service/auth @{Basic="false"}) and AllowUnencrypted.'; manual=$false }
  'winrm_http' = [ordered]@{ key='winrm_http'; title='WinRM Exposed Over Unencrypted HTTP'; severity='Low'; cvss=[double]4.3; description='Windows Remote Management is reachable over HTTP (5985). Although payloads are usually encrypted with Kerberos/NTLM, the service exposes a remote administration surface and supports password spraying.'; remediation='Restrict WinRM to management networks, prefer HTTPS (5986) with a trusted certificate.'; manual=$false }
  'x11_open' = [ordered]@{ key='x11_open'; title='X11 Server Accepts Unauthenticated Connections'; severity='Critical'; cvss=[double]9.8; description='The X server allows any client to connect (xhost +), enabling keystroke logging, screenshots and command injection into the user''s session.'; remediation='Disable TCP listening for X (-nolisten tcp) and remove ''xhost +'' access control exceptions.'; manual=$false }
}


$Script:CheckList = [ordered]@{
    'tls'           = 'TLS/SSL: deprecated protocols, certificate expired/expiring/self-signed/untrusted, weak key, hostname'
    'http'          = 'HTTP: version disclosure, headers, HSTS, clickjacking, cookies, Host header injection, TRACE, methods'
    'cors'          = 'CORS: arbitrary origin / null origin reflection'
    'dirsearch'     = 'Directory / file discovery (dirsearch-style) + directory listing on found folders'
    'smb'           = 'SMB: SMBv1 enabled, message signing not required'
    'rdp'           = 'RDP: Network Level Authentication (NLA) not enforced'
    'ssh'           = 'SSH: weak algorithms, Terrapin (CVE-2023-48795), version disclosure'
    'ftp'           = 'FTP: anonymous login, cleartext (no AUTH TLS), banner'
    'smtp'          = 'SMTP: STARTTLS missing, AUTH before TLS, VRFY, banner'
    'cleartext'     = 'Telnet / POP3 / IMAP cleartext services'
    'ldap'          = 'LDAP: anonymous bind read access, LDAP signing not required'
    'dns'           = 'DNS: open recursion, version.bind disclosure (UDP 53)'
    'snmp'          = 'SNMP: default / weak community strings (UDP 161)'
    'mssql'         = 'MSSQL: version / instance disclosure (SQL Browser), end-of-life version'
    'mysql'         = 'MySQL/MariaDB version disclosure'
    'redis'         = 'Redis unauthenticated access'
    'memcached'     = 'Memcached unauthenticated access'
    'elasticsearch' = 'Elasticsearch unauthenticated access'
    'couchdb'       = 'CouchDB unauthenticated database listing'
    'containers'    = 'Docker API, Kubernetes API, kubelet exposure'
    'vnc'           = 'VNC without authentication'
    'winrm'         = 'WinRM over HTTP, Basic authentication'
    'version'       = 'Service version disclosure on any other open port'
}

if ($ListChecks) {
    $Script:CheckList.GetEnumerator() | ForEach-Object { '{0,-14} {1}' -f $_.Key, $_.Value }
    return
}

# ------------------------------------------------------------------------------------------------ utilities
function Get-PvNow { (Get-Date).ToString('yyyy-MM-ddTHH:mm:sszzz') }

function Test-Rx([string]$Text, [string]$Pattern) {
    if (-not $Text -or -not $Pattern) { return $false }
    return [regex]::IsMatch($Text, $Pattern, $Script:RxOpt)
}
function Get-Rx([string]$Text, [string]$Pattern) {
    if (-not $Text) { return $null }
    $m = [regex]::Match($Text, $Pattern, $Script:RxOpt)
    if ($m.Success) { return $m } else { return $null }
}
function Get-RxAll([string]$Text, [string]$Pattern) {
    if (-not $Text) { return @() }
    return @([regex]::Matches($Text, $Pattern, $Script:RxOpt))
}

function ConvertTo-PvCsvField([string]$s) {
    if ($null -eq $s) { $s = '' }
    if ($s -match '[",\r\n]') { return '"' + ($s -replace '"', '""') + '"' }
    return $s
}
function Write-PvCsvRow([string]$Path, [object[]]$Fields) {
    $line = ($Fields | ForEach-Object { ConvertTo-PvCsvField ([string]$_) }) -join ','
    for ($try = 0; $try -lt 20; $try++) {   # background jobs append to the same log
        try { [IO.File]::AppendAllText($Path, $line + "`r`n", [Text.Encoding]::UTF8); return } catch { Start-Sleep -Milliseconds 50 }
    }
}

function ConvertTo-PvHashtable($o) {
    if ($null -eq $o) { return $null }
    if ($o -is [datetime]) { return $o.ToString('yyyy-MM-ddTHH:mm:sszzz') }          # PS7 ConvertFrom-Json turns ISO strings into dates
    if ($o -is [datetimeoffset]) { return $o.ToString('yyyy-MM-ddTHH:mm:sszzz') }
    if ($o -is [Management.Automation.PSCustomObject]) {
        $h = @{}; foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = ConvertTo-PvHashtable $p.Value }; return $h
    }
    if ($o -is [Collections.IEnumerable] -and $o -isnot [string]) {
        $l = New-Object Collections.ArrayList; foreach ($x in $o) { [void]$l.Add((ConvertTo-PvHashtable $x)) }; return ,$l
    }
    return $o
}

function Get-PvSafeName([string]$s, [int]$n = 80) {
    $x = ($s -replace '[^A-Za-z0-9._-]+', '_').Trim('_')
    if ($x.Length -gt $n) { $x = $x.Substring(0, $n) }
    return $x
}

$Script:LogLock = New-Object Object
function Write-PvLog($Started, $Finished, $Ip, $Port, $Proto, $Check, $Cmd) {
    if (-not $Script:ActivityLog) { return }
    $src = ''
    if ($Script:SourceIps.ContainsKey([string]$Ip)) { $src = $Script:SourceIps[[string]$Ip] }
    Write-PvCsvRow $Script:ActivityLog @($Started, $Finished, $src, $Ip, $Port, $Proto, $Check, $Cmd, 0)
}

# ------------------------------------------------------------------------------------------------ result model
function New-PvList { return ,(New-Object System.Collections.ArrayList) }

function New-PvResult([string]$Check, $Svc) {
    return [ordered]@{
        check = $Check; host = $Svc.host; port = [int]$Svc.port; proto = $Svc.proto; hostname = $Svc.hostname
        status = 'SAFE'; issues = (New-PvList); notes = (New-PvList); steps = (New-PvList); marks = (New-PvList)
        details = @{}; error = ''; evidence_png = ''; evidence_txt = ''; issue_pngs = @{}; tests = (New-PvList)
        safe_pngs = @{}
    }
}

function Add-PvStep($R, [string]$Cmd, [string]$Output, [string]$Started = '') {
    if (-not $Started) { $Started = Get-PvNow }
    $out = ([string]$Output -replace "`r", '').TrimEnd()
    $st = [ordered]@{ cmd = $Cmd; output = $out; rc = 0; started = $Started; ts = (Get-PvNow); ansi = '' }
    [void]$R.steps.Add($st)
    Write-PvLog $Started $st.ts ($(if ($R.hostname) { $R.hostname } else { $R.host })) $R.port $R.proto $R.check $Cmd
    return $out
}

function Add-PvIssue($R, [string]$Key, [string[]]$Marks = @(), [string]$Detail = '') {
    $iss = $Catalog[$Key]
    if (-not $iss) { throw "Unknown issue key $Key" }
    if (-not (@($R.issues) | Where-Object { $_.key -eq $Key })) { [void]$R.issues.Add($iss) }
    if ($Detail) {
        if (-not $R.details.ContainsKey($Key)) { $R.details[$Key] = (New-PvList) }
        [void]$R.details[$Key].Add($Detail)
    }
    $step = $R.steps.Count - 1
    $kind = 'red'; if ($iss.manual) { $kind = 'yellow' }
    foreach ($m in $Marks) { if ($m) { [void]$R.marks.Add(@($step, $m, $Key, $kind)) } }
    if (-not (@($R.tests) | Where-Object { $_.issue.key -eq $Key })) {
        [void]$R.tests.Add([ordered]@{ issue = $iss; step = $step; safe = (New-PvList) })
    }
}

function Add-PvTested($R, [string]$Key, [string[]]$Safe = @()) {
    $iss = $Catalog[$Key]
    $t = @($R.tests) | Where-Object { $_.issue.key -eq $Key } | Select-Object -First 1
    if ($t) { foreach ($s in $Safe) { if ($s) { [void]$t.safe.Add($s) } }; return }
    $list = New-PvList
    foreach ($s in $Safe) { if ($s) { [void]$list.Add($s) } }
    [void]$R.tests.Add([ordered]@{ issue = $iss; step = ($R.steps.Count - 1); safe = $list })
}

function Complete-PvResult($R) {
    if ($R.status -eq 'N/A') { return }
    if (@($R.issues) | Where-Object { -not $_.manual }) { $R.status = 'VULNERABLE' }
    elseif ($R.issues.Count -gt 0) { $R.status = 'MANUAL_VERIFICATION' }
    elseif ($R.error) { $R.status = 'ERROR' }
    else { $R.status = 'SAFE' }
}

function Get-PvLabel($R) {
    $n = $R.host; if ($R.hostname) { $n = $R.hostname }
    if ($R.port) { return "${n}:$($R.port)" } else { return $n }
}

function Get-PvTestStatus($R, [string]$Key) {
    foreach ($i in $R.issues) { if ($i.key -eq $Key) { if ($i.manual) { return 'Manual Verification' } else { return 'Vulnerable' } } }
    return 'Not Vulnerable'
}

# ------------------------------------------------------------------------------------------------ targets
function ConvertFrom-PvTargets([string[]]$Items) {
    $out = [ordered]@{}
    foreach ($raw in $Items) {
        foreach ($tok in ($raw -split '[,\s]+')) {
            if (-not $tok -or $tok.StartsWith('#')) { continue }
            $hostname = ''; $extra = $null
            $t = $tok -replace '^[a-z][a-z0-9+.-]*://', ''
            $t = ($t -split '/')[0]
            if ($tok -match '^(\d+\.\d+\.\d+\.\d+)/(\d+)$') {
                $base = [Net.IPAddress]::Parse($Matches[1]).GetAddressBytes(); [Array]::Reverse($base)
                $baseInt = [BitConverter]::ToUInt32($base, 0); $bits = [int]$Matches[2]
                if ($bits -lt 16) { Write-Warning "Skipping $tok (larger than /16)"; continue }
                $size = [math]::Pow(2, 32 - $bits); $net = $baseInt - ($baseInt % $size)
                $first = 1; $last = $size - 2; if ($size -le 2) { $first = 0; $last = $size - 1 }
                for ($i = $first; $i -le $last; $i++) {
                    $b = [BitConverter]::GetBytes([uint32]($net + $i)); [Array]::Reverse($b)
                    $ip = ([Net.IPAddress]::new($b)).ToString(); $out["$ip|"] = [ordered]@{ ip = $ip; hostname = ''; extra = @() }
                }
                continue
            }
            if ($tok -match '^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$') {
                for ($i = [int]$Matches[2]; $i -le [int]$Matches[3]; $i++) {
                    $ip = "$($Matches[1])$i"; $out["$ip|"] = [ordered]@{ ip = $ip; hostname = ''; extra = @() }
                }
                continue
            }
            if ($t -match '^(.+):(\d+)$') { $t = $Matches[1]; $extra = [int]$Matches[2] }
            elseif ($tok -match '^https://') { $extra = 443 } elseif ($tok -match '^http://') { $extra = 80 }
            $ipObj = $null
            if ([Net.IPAddress]::TryParse($t, [ref]$ipObj)) { $ip = $ipObj.ToString() }
            else {
                $hostname = $t.ToLower()
                try { $ip = ([Net.Dns]::GetHostAddresses($hostname) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1).ToString() }
                catch { Write-Warning "Could not resolve $hostname"; continue }
            }
            $k = "$ip|$hostname"
            if (-not $out.Contains($k)) { $out[$k] = [ordered]@{ ip = $ip; hostname = $hostname; extra = @() } }
            if ($extra) { $out[$k].extra += $extra }
        }
    }
    return ,([object[]]@($out.Values))
}

function ConvertFrom-PvPorts([string]$Spec) {
    if ($Spec -in @('all', '-', '1-65535', 'full')) { return 1..65535 }
    if ($Spec -eq 'checks') { return $Script:CheckPorts }
    if ($Spec -eq 'top1000') { return @($Script:CheckPorts + (1..1024)) | Sort-Object -Unique }
    $set = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($p in ($Spec -split ',')) {
        $p = $p.Trim(); if (-not $p) { continue }
        if ($p -match '^(\d*)-(\d*)$') {
            $a = 1; $b = 65535; if ($Matches[1]) { $a = [int]$Matches[1] }; if ($Matches[2]) { $b = [int]$Matches[2] }
            for ($i = $a; $i -le $b; $i++) { [void]$set.Add($i) }
        } else { [void]$set.Add([int]$p) }
    }
    return @($set)
}

function Get-PvSourceIp([string]$Ip) {
    try {
        $u = New-Object Net.Sockets.UdpClient
        $u.Connect($Ip, 9); $a = $u.Client.LocalEndPoint.Address.ToString(); $u.Close(); return $a
    } catch { return 'unknown' }
}

function Test-PvWindow {
    if (-not $Script:WindowSpec) { return $true }
    $now = (Get-Date).Hour * 60 + (Get-Date).Minute
    $s = $Script:WindowSpec[0]; $e = $Script:WindowSpec[1]
    if ($s -lt $e) { return ($now -ge $s -and $now -lt $e) } else { return ($now -ge $s -or $now -lt $e) }
}
function Wait-PvWindow {
    $told = $false
    while (-not (Test-PvWindow)) {
        if (-not $told) { Write-Host "[!] Outside the approved scan window ($Window) - paused. Ctrl-C to stop." -ForegroundColor Yellow; $told = $true }
        Start-Sleep -Seconds 30
    }
}

# ------------------------------------------------------------------------------------------------ network primitives
$Script:CertCallback = [System.Net.Security.RemoteCertificateValidationCallback] { param($s, $c, $ch, $e) $true }

function Connect-PvTcp([string]$Ip, [int]$Port, [int]$Ms = $Timeout) {
    $c = New-Object Net.Sockets.TcpClient
    try {
        $t = $c.ConnectAsync($Ip, $Port)
        if ($t.Wait($Ms) -and $c.Connected) { $c.ReceiveTimeout = $Ms; $c.SendTimeout = $Ms; $c.NoDelay = $true; return $c }
    } catch { }
    try { $c.Close() } catch { }
    return $null
}

function Read-PvStream($Stream, [int]$FirstMs = 1500, [int]$NextMs = 400, [int]$Max = 65536) {
    $buf = New-Object byte[] 8192
    $ms = New-Object IO.MemoryStream
    try { $Stream.ReadTimeout = $FirstMs } catch { }
    try {
        while ($ms.Length -lt $Max) {
            $n = $Stream.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            $ms.Write($buf, 0, $n)
            try { $Stream.ReadTimeout = $NextMs } catch { }
        }
    } catch { }
    return ,$ms.ToArray()
}

function Send-PvBytes($Stream, [byte[]]$Bytes) { try { $Stream.Write($Bytes, 0, $Bytes.Length); $Stream.Flush(); return $true } catch { return $false } }
function Send-PvText($Stream, [string]$Text) { return (Send-PvBytes $Stream ($Script:Latin1.GetBytes($Text))) }
function ConvertTo-PvText([byte[]]$Bytes) { if (-not $Bytes) { return '' }; return $Script:Latin1.GetString($Bytes) }

function Get-PvTlsProtocols {
    $names = [enum]::GetNames([Security.Authentication.SslProtocols])
    $map = [ordered]@{}
    foreach ($n in @('Ssl3', 'Tls', 'Tls11', 'Tls12', 'Tls13')) { if ($names -contains $n) { $map[$n] = [Security.Authentication.SslProtocols]$n } }
    return $map
}
$Script:TlsProtos = Get-PvTlsProtocols
$Script:TlsDefault = [Security.Authentication.SslProtocols]0
foreach ($p in @('Tls', 'Tls11', 'Tls12', 'Tls13')) { if ($Script:TlsProtos.Contains($p)) { $Script:TlsDefault = $Script:TlsDefault -bor $Script:TlsProtos[$p] } }

function Open-PvTls($Client, [string]$Sni, $Protocols = $Script:TlsDefault) {
    $ssl = New-Object Net.Security.SslStream($Client.GetStream(), $false, $Script:CertCallback)
    $ssl.ReadTimeout = $Timeout; $ssl.WriteTimeout = $Timeout
    $ssl.AuthenticateAsClient($Sni, $null, $Protocols, $false)
    return $ssl
}

function Test-PvTlsQuick([string]$Ip, [int]$Port, [string]$Sni) {
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return $false }
    try { $s = Open-PvTls $c ($(if ($Sni) { $Sni } else { $Ip })); $s.Dispose(); return $true } catch { return $false } finally { $c.Close() }
}

function Send-PvUdp([string]$Ip, [int]$Port, [byte[]]$Bytes, [int]$Ms = 1500) {
    $u = New-Object Net.Sockets.UdpClient
    try {
        $u.Client.ReceiveTimeout = $Ms
        $u.Connect($Ip, $Port)
        [void]$u.Send($Bytes, $Bytes.Length)
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        return ,$u.Receive([ref]$ep)
    } catch { return ,([byte[]]@()) } finally { $u.Close() }
}

# ------------------------------------------------------------------------------------------------ discovery
function Invoke-PvPortScan($Hosts, [int[]]$PortList, [int]$Batch, [int]$Ms, [int]$PauseMs) {
    $open = New-Object System.Collections.ArrayList
    $jobs = New-Object 'System.Collections.Generic.List[object]'
    foreach ($h in @($Hosts)) { foreach ($p in @($PortList)) { $jobs.Add([object[]]@([string]$h, [int]$p)) } }
    $total = $jobs.Count; $done = 0
    for ($i = 0; $i -lt $total; $i += $Batch) {
        if ($Script:WindowSpec) { Wait-PvWindow }
        $slice = $jobs.GetRange($i, [math]::Min($Batch, $total - $i))
        $pending = New-Object 'System.Collections.Generic.List[object]'
        foreach ($j in $slice) {
            $c = New-Object Net.Sockets.TcpClient
            $t = $null
            try { $t = $c.ConnectAsync($j[0], [int]$j[1]) } catch { }
            $pending.Add([object[]]@($c, $t, $j[0], $j[1]))
        }
        $tasks = @($pending | Where-Object { $_[1] } | ForEach-Object { $_[1] })
        if ($tasks.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$tasks, $Ms) } catch { } }
        foreach ($p in $pending) {
            $ok = $false
            try { $ok = ($p[1] -and $p[1].Status -eq 'RanToCompletion' -and $p[0].Connected) } catch { }
            if ($ok) { [void]$open.Add(@($p[2], [int]$p[3])); Write-Host ("    + Discovered open port {0}/tcp on {1}" -f $p[3], $p[2]) -ForegroundColor Green }
            try { $p[0].Close() } catch { }
        }
        $done += $slice.Count
        Write-Progress -Activity 'PieVa port discovery' -Status "$done / $total probes" -PercentComplete ([math]::Min(100, $done * 100 / [math]::Max(1, $total)))
        if ($PauseMs) { Start-Sleep -Milliseconds $PauseMs }
    }
    Write-Progress -Activity 'PieVa port discovery' -Completed
    return ,$open
}

# ------------------------------------------------------------------------------------------------ host discovery (ping)
$Script:PingTcpPorts = @(22, 80, 135, 139, 443, 445, 3389, 8080)

function Invoke-PvPingSweep([string[]]$Ips) {
    $state = @{}
    $tasks = @{}
    foreach ($ip in $Ips) { try { $tasks[$ip] = (New-Object Net.NetworkInformation.Ping).SendPingAsync($ip, 1500) } catch { } }
    if ($tasks.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($tasks.Values), 3000) } catch { } }
    foreach ($ip in $tasks.Keys) {
        $t = $tasks[$ip]
        if ($t.Status -eq 'RanToCompletion' -and $t.Result.Status -eq 'Success') { $ttl = ''; if ($t.Result.Options) { $ttl = " ttl=$($t.Result.Options.Ttl)" }; $state[$ip] = "ICMP echo reply$ttl" }
    }
    $rest = @($Ips | Where-Object { -not $state.ContainsKey($_) })
    if ($rest.Count) {
        $pending = New-Object 'System.Collections.Generic.List[object]'
        foreach ($ip in $rest) { foreach ($p in $Script:PingTcpPorts) {
            $c = New-Object Net.Sockets.TcpClient; $t = $null
            try { $t = $c.ConnectAsync($ip, $p) } catch { }
            $pending.Add([object[]]@($ip, $p, $c, $t)) } }
        $all = @($pending | Where-Object { $_[3] } | ForEach-Object { $_[3] })
        if ($all.Count) { try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]$all, 2000) } catch { } }
        foreach ($x in $pending) {
            $ip = $x[0]; $t = $x[3]
            if (-not $state.ContainsKey($ip) -and $t) {
                if ($t.Status -eq 'RanToCompletion') { $state[$ip] = "TCP $($x[1]) open" }
                elseif ($t.Status -eq 'Faulted') {
                    $e = $t.Exception.InnerException
                    if ($e -is [Net.Sockets.SocketException] -and $e.SocketErrorCode -eq 'ConnectionRefused') { $state[$ip] = "TCP $($x[1]) closed (RST)" }
                }
            }
            try { $x[2].Close() } catch { }
        }
    }
    return $state
}

$Script:PortNames = @{
    21 = 'ftp'; 22 = 'ssh'; 23 = 'telnet'; 25 = 'smtp'; 53 = 'domain'; 80 = 'http'; 110 = 'pop3'; 111 = 'rpcbind'
    135 = 'msrpc'; 139 = 'netbios-ssn'; 143 = 'imap'; 389 = 'ldap'; 443 = 'https'; 445 = 'microsoft-ds'; 465 = 'smtps'
    587 = 'submission'; 636 = 'ldaps'; 993 = 'imaps'; 995 = 'pop3s'; 1433 = 'ms-sql-s'; 1521 = 'oracle-tns'; 2049 = 'nfs'
    2375 = 'docker'; 2376 = 'docker'; 2525 = 'smtp'; 3268 = 'ldap'; 3269 = 'ldaps'; 3306 = 'mysql'; 3389 = 'ms-wbt-server'
    5432 = 'postgresql'; 5900 = 'vnc'; 5901 = 'vnc'; 5984 = 'couchdb'; 5985 = 'wsman'; 5986 = 'wsmans'; 6379 = 'redis'
    6443 = 'kubernetes'; 9200 = 'elasticsearch'; 10250 = 'kubelet'; 10255 = 'kubelet'; 11211 = 'memcache'; 27017 = 'mongodb'
    2323 = 'telnet'; 2222 = 'ssh'; 8080 = 'http'; 8443 = 'https'
}
$Script:NoTlsProbe = @(21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 445, 587, 1433, 2049, 2525, 3306, 3389, 5432, 5900, 5901, 6379, 11211, 27017, 2323, 2222)
$Script:NonHttp = @('ssh', 'ftp', 'smtp', 'submission', 'telnet', 'pop3', 'imap', 'mysql', 'ms-sql-s', 'microsoft-ds', 'netbios-ssn',
    'msrpc', 'ldap', 'domain', 'ms-wbt-server', 'redis', 'mongodb', 'postgresql', 'vnc', 'rpcbind', 'nfs', 'memcache', 'oracle-tns')

function Get-PvBannerName([string]$Banner, [byte[]]$Raw) {
    if ($Banner -match '^SSH-') { return 'ssh' }
    if ($Banner -match '^220[ -].*(FTP|FileZilla|Pure-FTPd|vsFTPd|ProFTPD|Serv-U)') { return 'ftp' }
    if ($Banner -match '^220[ -].*(SMTP|ESMTP|Postfix|Exim|Sendmail|Exchange|mail)') { return 'smtp' }
    if ($Banner -match '^220[ -]') { return 'ftp' }
    if ($Banner -match '^\+OK') { return 'pop3' }
    if ($Banner -match '^\* OK') { return 'imap' }
    if ($Banner -match '^RFB \d{3}\.\d{3}') { return 'vnc' }
    if ($Raw -and $Raw.Length -gt 5 -and $Raw[0] -eq 0xFF -and $Raw[1] -ge 0xFB) { return 'telnet' }
    if ($Raw -and $Raw.Length -gt 6 -and $Raw[4] -eq 0x0A -and $Raw[3] -eq 0) { return 'mysql' }
    if ($Banner -match '^HTTP/') { return 'http' }
    return ''
}

function Get-PvServiceInfo($Ip, [int]$Port, [string]$Hostname) {
    $svc = [ordered]@{ host = $Ip; port = $Port; proto = 'tcp'; name = ''; product = ''; version = ''; tunnel = ''; hostname = $Hostname; banner = '' }
    $sni = $Ip; if ($Hostname) { $sni = $Hostname }
    if ($Script:NoTlsProbe -notcontains $Port -and (Test-PvTlsQuick $Ip $Port $sni)) { $svc.tunnel = 'ssl' }
    $c = Connect-PvTcp $Ip $Port
    if ($c) {
        try {
            $stream = $c.GetStream()
            if ($svc.tunnel) { $stream = Open-PvTls $c $sni }
            $raw = Read-PvStream $stream 1500 300 4096
            $text = ConvertTo-PvText $raw
            $first = (($text -split "`n")[0]).Trim()
            $svc.banner = $first
            $svc.name = Get-PvBannerName $first $raw
            if (-not $svc.name) {
                [void](Send-PvText $stream "HEAD / HTTP/1.0`r`nHost: $sni`r`nUser-Agent: $($Script:UA)`r`n`r`n")
                $resp = ConvertTo-PvText (Read-PvStream $stream 2000 300 4096)
                if ($resp -match '^HTTP/') {
                    $svc.name = 'http'
                    $srv = Get-Rx $resp '^Server:\s*(.+)$'
                    if ($srv) { $svc.banner = $srv.Groups[1].Value.Trim() }
                }
            }
        } catch { } finally { try { $c.Close() } catch { } }
    }
    if (-not $svc.name -and $Script:PortNames.ContainsKey($Port)) { $svc.name = $Script:PortNames[$Port] }
    if ($svc.name -eq 'https') { $svc.name = 'http'; $svc.tunnel = 'ssl' }
    if ($svc.banner) {
        $pv = Get-Rx $svc.banner '([A-Za-z][\w.\-/ ]*?)[ /_-]v?(\d+(?:\.\d+)+[\w.\-]*)'
        if ($pv) { $svc.product = $pv.Groups[1].Value.Trim(); $svc.version = $pv.Groups[2].Value }
    }
    return $svc
}

# ------------------------------------------------------------------------------------------------ helpers for checks
$Script:Evil = 'evil-pieva.com'
$Script:WebExclude = @(5985, 5986, 47001, 2375, 2376, 10250, 10255, 2379, 6443, 9200, 5984, 3389)

function Get-PvTarget($Svc) { if ($Svc.hostname) { return $Svc.hostname } else { return $Svc.host } }

function Get-PvUrl($Svc, [string]$Path = '/') {
    $scheme = 'http'; if ($Svc.tunnel -eq 'ssl') { $scheme = 'https' }
    $def = 80; if ($scheme -eq 'https') { $def = 443 }
    $portPart = ''; if ([int]$Svc.port -ne $def) { $portPart = ":$($Svc.port)" }
    return "${scheme}://$(Get-PvTarget $Svc)$portPart$Path"
}

function Format-PvArg([string]$a) { if ($a -match '[\s''"&|;<>()]') { return "'" + ($a -replace "'", "''") + "'" } else { return $a } }

function Invoke-PvCurl($R, [string[]]$CArgs, [string]$Suffix = '') {
    $all = @()
    if ($Script:UA) { $all += @('-A', $Script:UA) }
    $all += $CArgs
    $started = Get-PvNow
    if ($Script:Curl) {
        $out = (& $Script:Curl @all 2>&1 | Out-String)
        $disp = $Script:CurlName + ' ' + (($CArgs | ForEach-Object { Format-PvArg $_ }) -join ' ') + $Suffix
    } else {
        $out = Invoke-PvRawHttp $CArgs
        $disp = 'Invoke-PvHttp ' + (($CArgs | ForEach-Object { Format-PvArg $_ }) -join ' ') + $Suffix
    }
    $out = $out -replace "`r", ''
    if ($R) { [void](Add-PvStep $R $disp $out $started) }
    return $out
}

function Invoke-PvRawHttp([string[]]$CArgs) {
    # minimal curl emulation (-X, -H, -i, -D -, -o) for hosts without curl.exe
    $method = 'GET'; $headers = @(); $url = $CArgs[-1]; $headersOnly = $false
    for ($i = 0; $i -lt $CArgs.Count; $i++) {
        switch ($CArgs[$i]) { '-X' { $method = $CArgs[$i + 1] } '-H' { $headers += $CArgs[$i + 1] } '-o' { $headersOnly = $true } }
    }
    if ($url -notmatch '^(https?)://([^/:]+)(?::(\d+))?(/.*)?$') { return '' }
    $tls = $Matches[1] -eq 'https'; $h = $Matches[2]; $port = 80; if ($tls) { $port = 443 }
    if ($Matches[3]) { $port = [int]$Matches[3] }; $path = '/'; if ($Matches[4]) { $path = $Matches[4] }
    $ip = $h; $tmp = $null
    if (-not [Net.IPAddress]::TryParse($h, [ref]$tmp)) { try { $ip = ([Net.Dns]::GetHostAddresses($h) | Select-Object -First 1).ToString() } catch { return '' } }
    $hostHdr = $h; foreach ($x in $headers) { if ($x -match '^Host:\s*(.+)$') { $hostHdr = $Matches[1] } }
    $req = "$method $path HTTP/1.1`r`nHost: $hostHdr`r`nUser-Agent: $($Script:UA)`r`nAccept: */*`r`nConnection: close`r`n"
    foreach ($x in $headers) { if ($x -notmatch '^Host:') { $req += "$x`r`n" } }
    $req += "`r`n"
    $c = Connect-PvTcp $ip $port
    if (-not $c) { return '' }
    try {
        $s = $c.GetStream(); if ($tls) { $s = Open-PvTls $c $h }
        [void](Send-PvText $s $req)
        $text = ConvertTo-PvText (Read-PvStream $s 8000 1500 262144)
        if ($headersOnly) { $text = ($text -split "`r`n`r`n", 2)[0] + "`r`n" }
        return $text
    } catch { return '' } finally { $c.Close() }
}

function Limit-PvLastStep($R, [int]$Keep = 25) {
    $st = $R.steps[$R.steps.Count - 1]
    $lines = $st.output -split "`n"
    if ($lines.Count -gt $Keep) {
        $st.output = ($lines[0..($Keep - 1)] -join "`n")
        $st.cmd = $st.cmd + " | Select-Object -First $Keep"
    }
}

function Invoke-PvTranscript([string]$Ip, [int]$Port, [string[]]$Send, [int]$WaitMs = 1500, [switch]$NoBanner) {
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return "Connection to ${Ip}:$Port failed" }
    $sb = New-Object Text.StringBuilder
    try {
        $s = $c.GetStream()
        if (-not $NoBanner) { [void]$sb.Append((ConvertTo-PvText (Read-PvStream $s $WaitMs 400 8192))) }
        foreach ($line in $Send) {
            $shown = $line; if ($line -like 'PASS *') { $shown = 'PASS pieva@example.com' }
            [void]$sb.Append("> $shown`n")
            if (-not (Send-PvText $s "$line`r`n")) { break }
            [void]$sb.Append((ConvertTo-PvText (Read-PvStream $s $WaitMs 400 65536)))
        }
    } catch { } finally { $c.Close() }
    return ($sb.ToString() -replace "`r", '')
}

# ------------------------------------------------------------------------------------------------ TLS
function Test-PvTlsVersionRaw([string]$Ip, [int]$Port, [string]$Sni, [int]$Minor) {
    # Raw ClientHello for SSLv3 (0)/TLS1.0 (1)/TLS1.1 (2): independent of what the scanning OS allows.
    $ciphers = [byte[]](0xC0,0x14,0xC0,0x13,0xC0,0x0A,0xC0,0x09,0x00,0x39,0x00,0x33,0x00,0x35,0x00,0x2F,0x00,0x0A,0x00,0x16,0x00,0x05,0x00,0x04,0xC0,0x12,0xC0,0x08,0x00,0x15,0x00,0x09,0x00,0xFF)
    $ext = New-Object Collections.Generic.List[byte]
    $isName = $Sni -and -not ($Sni -match '^\d+\.\d+\.\d+\.\d+$')
    if ($isName) {
        $nb = [Text.Encoding]::ASCII.GetBytes($Sni); $l = $nb.Length
        $ext.AddRange([byte[]](0x00,0x00,[byte](($l + 5) -shr 8),[byte](($l + 5) -band 0xFF),[byte](($l + 3) -shr 8),[byte](($l + 3) -band 0xFF),0x00,[byte]($l -shr 8),[byte]($l -band 0xFF))); $ext.AddRange($nb)
    }
    $ext.AddRange([byte[]](0x00,0x0A,0x00,0x08,0x00,0x06,0x00,0x17,0x00,0x18,0x00,0x19))   # supported_groups
    $ext.AddRange([byte[]](0x00,0x0B,0x00,0x02,0x01,0x00))                                 # ec_point_formats
    $rnd = New-Object byte[] 32; (New-Object Random).NextBytes($rnd)
    $body = New-Object Collections.Generic.List[byte]
    $body.AddRange([byte[]](0x03,[byte]$Minor)); $body.AddRange($rnd); $body.Add(0x00)
    $body.AddRange([byte[]]([byte]($ciphers.Length -shr 8),[byte]($ciphers.Length -band 0xFF))); $body.AddRange($ciphers)
    $body.AddRange([byte[]](0x01,0x00))
    if ($Minor -ge 1) { $body.AddRange([byte[]]([byte]($ext.Count -shr 8),[byte]($ext.Count -band 0xFF))); $body.AddRange($ext) }
    $hs = New-Object Collections.Generic.List[byte]
    $hs.AddRange([byte[]](0x01,0x00,[byte]($body.Count -shr 8),[byte]($body.Count -band 0xFF))); $hs.AddRange($body)
    $rec = [byte[]](0x16,0x03,[byte]$Minor,[byte]($hs.Count -shr 8),[byte]($hs.Count -band 0xFF)) + $hs.ToArray()
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return 'connection failed' }
    try {
        $st = $c.GetStream(); [void](Send-PvBytes $st $rec); $d = Read-PvStream $st 4000 300 4096
        if ($d.Length -ge 11 -and $d[0] -eq 0x16 -and $d[5] -eq 0x02) {
            if ($d[9] -eq 3 -and $d[10] -eq $Minor) { return 'enabled' } else { return 'not offered' }
        }
        if ($d.Length -ge 7 -and $d[0] -eq 0x15) { return 'not offered' }
        return 'not offered'
    } catch { return 'not offered' } finally { $c.Close() }
}

function Get-PvTlsReport([string]$Ip, [int]$Port, [string]$Sni) {
    $L = New-Object Collections.Generic.List[string]
    $L.Add(('{0,-18}: {1}:{2}  (SNI {3})' -f 'Target', $Ip, $Port, $Sni))
    $labels = [ordered]@{ Ssl3 = 'SSLv3'; Tls = 'TLSv1.0'; Tls11 = 'TLSv1.1'; Tls12 = 'TLSv1.2'; Tls13 = 'TLSv1.3' }
    $cert = $null; $neg = ''
    $rawMinor = @{ Ssl3 = 0; Tls = 1; Tls11 = 2 }
    foreach ($k in $labels.Keys) {
        if ($rawMinor.ContainsKey($k)) { $L.Add(('{0,-18}: {1}' -f $labels[$k], (Test-PvTlsVersionRaw $Ip $Port $Sni $rawMinor[$k]))); continue }
        if (-not $Script:TlsProtos.Contains($k)) { $L.Add(('{0,-18}: not testable on this host' -f $labels[$k])); continue }
        $c = Connect-PvTcp $Ip $Port
        if (-not $c) { $L.Add(('{0,-18}: connection failed' -f $labels[$k])); continue }
        try {
            $s = Open-PvTls $c $Sni $Script:TlsProtos[$k]
            $L.Add(('{0,-18}: enabled' -f $labels[$k]))
            if ($s.RemoteCertificate) { $cert = $s.RemoteCertificate }
            $neg = '{0} / {1} {2} bits / {3}' -f $s.SslProtocol, $s.CipherAlgorithm, $s.CipherStrength, $s.KeyExchangeAlgorithm
            $s.Dispose()
        } catch { $L.Add(('{0,-18}: not offered' -f $labels[$k])) } finally { $c.Close() }
    }
    if ($neg) { $L.Add(('{0,-18}: {1}' -f 'Negotiated', $neg)) }
    if ($cert) {
        $c2 = New-Object Security.Cryptography.X509Certificates.X509Certificate2($cert)
        $san = ($c2.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }) -join ', '
        $san = $san -replace 'DNS Name=', 'DNS:' -replace 'IP Address=', 'IP:'
        $ks = ''; $alg = $c2.PublicKey.Oid.FriendlyName
        if ($alg -match 'RSA') {
            try { $ks = "RSA $($c2.PublicKey.GetRSAPublicKey().KeySize) bits" } catch { }
            if ($ks -notmatch '\d') { try { $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c2); $ks = "RSA $($rsa.KeySize) bits" } catch { } }
            if ($ks -notmatch '\d') { $len = $c2.PublicKey.EncodedKeyValue.RawData.Length; $ks = "RSA $(@(1024, 2048, 3072, 4096) | Sort-Object { [math]::Abs($_ / 8 + 14 - $len) } | Select-Object -First 1) bits" }
        } else {
            try { $ks = "EC $($c2.PublicKey.GetECDsaPublicKey().KeySize) bits" } catch { }
            if ($ks -notmatch '\d') { try { $ec = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c2); $ks = "EC $($ec.KeySize) bits" } catch { } }
        }
        $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $ok = $false; try { $ok = $chain.Build($c2) } catch { }
        $why = (@($chain.ChainStatus) | ForEach-Object { $_.Status }) -join ', '
        $L.Add(('{0,-18}: {1}' -f 'Subject', $c2.Subject))
        $L.Add(('{0,-18}: {1}' -f 'Issuer', $c2.Issuer))
        $L.Add(('{0,-18}: {1}' -f 'SAN', $(if ($san) { $san } else { '-' })))
        $L.Add(('{0,-18}: {1}' -f 'Not valid before', $c2.NotBefore.ToString('yyyy-MM-dd HH:mm:ss')))
        $L.Add(('{0,-18}: {1}' -f 'Not valid after', $c2.NotAfter.ToString('yyyy-MM-dd HH:mm:ss')))
        $L.Add(('{0,-18}: {1}' -f 'Key', $ks))
        $L.Add(('{0,-18}: {1}' -f 'Signature', $c2.SignatureAlgorithm.FriendlyName))
        $L.Add(('{0,-18}: {1}{2}' -f 'Chain trusted', $ok, $(if (-not $ok -and $why) { " ($why)" } else { '' })))
    }
    return ($L -join "`n")
}

function Test-PvNameMatch([string]$Name, [string]$Pattern) {
    $n = $Name.ToLower().TrimEnd('.'); $p = $Pattern.ToLower().TrimEnd('.')
    if ($p.StartsWith('*.')) { return ($n.EndsWith($p.Substring(1)) -and ($n.Split('.').Count -eq $p.Split('.').Count)) }
    return $n -eq $p
}

function Invoke-PvCheckTls($Svc) {
    $r = New-PvResult 'tls' $Svc
    $sni = Get-PvTarget $Svc
    $out = Add-PvStep $r "Test-PvTls -Target $sni -Port $($Svc.port)" (Get-PvTlsReport $Svc.host ([int]$Svc.port) $sni)
    if (-not (Test-Rx $out ':\s+enabled')) { $r.status = 'N/A'; [void]$r.notes.Add('No TLS handshake possible'); return $r }
    Add-PvTested $r 'tls_deprecated' '^(SSLv3|TLSv1\.0|TLSv1\.1)\s+: not offered'
    $bad = @(Get-RxAll $out '^(SSLv3|TLSv1\.0|TLSv1\.1)\s+: enabled' | ForEach-Object { $_.Groups[1].Value })
    if ($bad.Count) { Add-PvIssue $r 'tls_deprecated' @($bad | ForEach-Object { '^' + [regex]::Escape($_) + '\s+: enabled' }) ($bad -join ', ') }
    $neg = Get-Rx $out '^Negotiated\s+: (.+)$'
    if ($neg -and ($neg.Groups[1].Value -match '(Rc4|TripleDes|\bDes\b|Null)' -or (($neg.Groups[1].Value -match ' (\d+) bits') -and [int]$Matches[1] -lt 128 -and [int]$Matches[1] -gt 0))) {
        Add-PvIssue $r 'tls_weak_ciphers' @('^Negotiated') $neg.Groups[1].Value
    }
    if (Test-Rx $out '^Key\s+:') {
        Add-PvTested $r 'tls_weak_key' '^Key\s+:', '^Signature\s+:'
        $k = Get-Rx $out '^Key\s+: (RSA|EC) (\d+) bits'
        if ($k -and (($k.Groups[1].Value -eq 'RSA' -and [int]$k.Groups[2].Value -lt 2048) -or ($k.Groups[1].Value -eq 'EC' -and [int]$k.Groups[2].Value -lt 224))) {
            Add-PvIssue $r 'tls_weak_key' @('^Key\s+:') "$($k.Groups[1].Value) $($k.Groups[2].Value) bits"
        }
        $sig = Get-Rx $out '^Signature\s+: (.+)$'
        if ($sig -and $sig.Groups[1].Value -match '(md5|sha1)') { Add-PvIssue $r 'tls_weak_key' @('^Signature\s+:') $sig.Groups[1].Value }
        $na = Get-Rx $out '^Not valid after\s+: (.+)$'
        if ($na) {
            $exp = [datetime]::ParseExact($na.Groups[1].Value.Trim(), 'yyyy-MM-dd HH:mm:ss', $null)
            Add-PvTested $r 'tls_expired' '^Not valid (before|after)\s+:'
            if ($exp -lt (Get-Date)) { Add-PvIssue $r 'tls_expired' @('^Not valid after') ('Expired on ' + $exp.ToString('yyyy-MM-dd')) }
            elseif (($exp - (Get-Date)).TotalDays -le 30) { Add-PvIssue $r 'tls_expiring' @('^Not valid after') ('Expires on ' + $exp.ToString('yyyy-MM-dd')) }
            else { Add-PvTested $r 'tls_expiring' '^Not valid after' }
        }
        $subj = (Get-Rx $out '^Subject\s+: (.*)$').Groups[1].Value.Trim()
        $iss = (Get-Rx $out '^Issuer\s+: (.*)$').Groups[1].Value.Trim()
        Add-PvTested $r 'tls_untrusted' '^Chain trusted\s+: True'
        if ($subj -and $subj -eq $iss) { Add-PvIssue $r 'tls_untrusted' @('^Subject\s+:', '^Issuer\s+:') 'Self-signed certificate' }
        $ct = Get-Rx $out '^Chain trusted\s+: False(.*)$'
        if ($ct) { Add-PvIssue $r 'tls_untrusted' @('^Chain trusted\s+: False') ('Chain not trusted' + $ct.Groups[1].Value) }
        if ($Svc.hostname) {
            Add-PvTested $r 'tls_mismatch' '^Subject\s+:', '^SAN\s+:'
            $names = @(Get-RxAll $out 'DNS:([^,\s]+)' | ForEach-Object { $_.Groups[1].Value })
            $cn = Get-Rx $subj 'CN=([^,]+)'; if ($cn) { $names += $cn.Groups[1].Value }
            if ($names.Count -and -not ($names | Where-Object { Test-PvNameMatch $Svc.hostname $_ })) {
                Add-PvIssue $r 'tls_mismatch' @('^Subject\s+:', '^SAN\s+:') "$($Svc.hostname) not in $($names -join ', ')"
            }
        }
    }
    return $r
}

# ------------------------------------------------------------------------------------------------ HTTP / CORS
function Invoke-PvCheckHttp($Svc) {
    $r = New-PvResult 'http' $Svc
    $url = Get-PvUrl $Svc
    $h = Invoke-PvCurl $r @('-sk', '-m', '20', '-L', '--max-redirs', '3', '-D', '-', '-o', $Script:NullDev, $url)
    if (-not (Test-Rx $h '^HTTP/')) { $r.error = 'No HTTP response'; return $r }
    $blocks = @([regex]::Split($h, '(?m)(?=^HTTP/\S+\s+\d{3})') | Where-Object { $_ -match '^HTTP/' })
    $final = $blocks[-1]; $lower = "`n" + $final.ToLower()
    $https = $url.StartsWith('https')
    Add-PvTested $r 'http_server_version' '^Server:'
    Add-PvTested $r 'http_sec_headers' '^(content-security-policy|x-content-type-options|referrer-policy):'
    Add-PvTested $r 'http_clickjacking' '^x-frame-options:|frame-ancestors'
    if ($https) { Add-PvTested $r 'http_hsts' '^strict-transport-security:' }
    if (Test-Rx $h '^set-cookie:') { Add-PvTested $r 'http_cookie_flags' '^set-cookie:.*(httponly|samesite|secure)' }
    $leaks = @(Get-RxAll $h '^(Server|X-Powered-By|X-AspNet-Version|X-AspNetMvc-Version):\s*(.+)$' |
        Where-Object { $_.Groups[2].Value -match '\d' } | ForEach-Object { "$($_.Groups[1].Value): $($_.Groups[2].Value.Trim())" } | Sort-Object -Unique)
    if ($leaks.Count) { Add-PvIssue $r 'http_server_version' @('^(Server|X-Powered-By|X-AspNet(Mvc)?-Version):.*\d') ($leaks -join '; ') }
    $missing = @('content-security-policy', 'x-content-type-options', 'referrer-policy' | Where-Object { $lower -notmatch "`n$($_):" })
    if ($missing.Count) { Add-PvIssue $r 'http_sec_headers' @('^HTTP/\S+\s+\d{3}') ('Missing: ' + ($missing -join ', ')) }
    if ($lower -notmatch "`nx-frame-options:" -and $lower -notmatch 'frame-ancestors') { Add-PvIssue $r 'http_clickjacking' @('^HTTP/\S+\s+\d{3}') }
    if ($https -and $lower -notmatch "`nstrict-transport-security:") { Add-PvIssue $r 'http_hsts' @('^HTTP/\S+\s+\d{3}') }
    $bad = @()
    foreach ($m in (Get-RxAll $h '^set-cookie:\s*(.+)$')) {
        $c = $m.Groups[1].Value.ToLower(); $miss = @()
        foreach ($f in @('httponly', 'samesite')) { if ($c -notmatch $f) { $miss += $f } }
        if ($https -and $c -notmatch 'secure') { $miss += 'secure' }
        if ($miss.Count) { $bad += ('{0} (no {1})' -f ($m.Groups[1].Value -split '=')[0], ($miss -join ', ')) }
    }
    if ($bad.Count) { Add-PvIssue $r 'http_cookie_flags' @('^set-cookie:') ($bad -join '; ') }

    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '20', '-H', "Host: $($Script:Evil)", $url)
    Add-PvTested $r 'http_host_injection' '^HTTP/\S+\s+\d{3}', '^location:'
    if ((Test-Rx $o ('^location:\s*\S*' + [regex]::Escape($Script:Evil))) -or (Test-Rx $o ('(href|src|action)=["'']?https?://' + [regex]::Escape($Script:Evil)))) {
        Add-PvIssue $r 'http_host_injection' @([regex]::Escape($Script:Evil))
    }
    Limit-PvLastStep $r 20

    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '20', '-X', 'TRACE', '-H', 'X-PieVa-Trace: probe', $url)
    Add-PvTested $r 'http_trace' '^HTTP/\S+\s+(400|403|404|405|501)'
    if ((Test-Rx $o '^HTTP/\S+\s+200') -and (Test-Rx $o '^TRACE /') -and (Test-Rx $o 'x-pieva-trace:\s*probe')) {
        Add-PvIssue $r 'http_trace' @('(^TRACE /|^X-PieVa-Trace)')
    }
    Limit-PvLastStep $r 20

    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '20', '-X', 'OPTIONS', $url)
    Add-PvTested $r 'http_methods' '^(Allow|Public):'
    $allow = Get-Rx $o '^(Allow|Public|Access-Control-Allow-Methods):\s*(.+)$'
    if ($allow -and $allow.Groups[2].Value -match '\b(PUT|DELETE|PROPFIND|MKCOL|MOVE|COPY)\b') {
        Add-PvIssue $r 'http_methods' @('^(Allow|Public|Access-Control-Allow-Methods):') $allow.Groups[2].Value.Trim()
    }
    Limit-PvLastStep $r 20

    $body = Invoke-PvCurl $null @('-sk', '-m', '20', '-L', '--max-redirs', '3', $url)
    $hits = @($body -split "`n" | Where-Object { $_ -match '(<title>Index of|Directory Listing For|\[To Parent Directory\]|type=["'']?password)' } |
        ForEach-Object { $t = $_.Trim(); if ($t.Length -gt 200) { $t.Substring(0, 200) } else { $t } } | Select-Object -First 15)
    if ($hits.Count) {
        [void](Add-PvStep $r "$($Script:CurlName) -sk -L $url | Select-String -Pattern 'Index of','Parent Directory','type=.?password'" ($hits -join "`n"))
        if ($hits | Where-Object { $_ -match 'Index of|Directory Listing|Parent Directory' }) { Add-PvIssue $r 'http_dirlisting' @('(Index of|Directory Listing|Parent Directory)') }
        if (-not $https -and ($hits | Where-Object { $_ -match 'password' })) { Add-PvIssue $r 'http_cleartext_login' @('type=["'']?password') }
    }
    return $r
}

function Invoke-PvCheckCors($Svc) {
    $r = New-PvResult 'cors' $Svc
    $url = Get-PvUrl $Svc
    $o = Invoke-PvCurl $r @('-sk', '-m', '20', '-D', '-', '-o', $Script:NullDev, '-H', "Origin: https://$($Script:Evil)", $url)
    if (-not (Test-Rx $o '^HTTP/')) { $r.error = 'No HTTP response'; return $r }
    Add-PvTested $r 'cors_reflect_cred' '^access-control-allow-origin:'
    Add-PvTested $r 'cors_reflect' '^access-control-allow-origin:'
    if (Test-Rx $o ('^access-control-allow-origin:\s*https://' + [regex]::Escape($Script:Evil))) {
        if (Test-Rx $o '^access-control-allow-credentials:\s*true') {
            Add-PvIssue $r 'cors_reflect_cred' @('^access-control-allow-(origin|credentials):')
            $keep = New-PvList; foreach ($t in $r.tests) { if ($t.issue.key -ne 'cors_reflect') { [void]$keep.Add($t) } }; $r.tests = $keep
        } else { Add-PvIssue $r 'cors_reflect' @('^access-control-allow-origin:') }
    }
    $o2 = Invoke-PvCurl $r @('-sk', '-m', '20', '-D', '-', '-o', $Script:NullDev, '-H', 'Origin: null', $url)
    Add-PvTested $r 'cors_null' '^access-control-allow-origin:'
    if (Test-Rx $o2 '^access-control-allow-origin:\s*null') { Add-PvIssue $r 'cors_null' @('^access-control-allow-origin:\s*null') }
    return $r
}

# ------------------------------------------------------------------------------------------------ SMB / RDP / SSH (raw protocol)
function Get-PvSmbReport([string]$Ip, [int]$Port) {
    $L = New-Object Collections.Generic.List[string]
    $L.Add(('{0,-22}: {1}:{2}' -f 'Target', $Ip, $Port))
    $smb1 = [byte[]](0x00,0x00,0x00,0x2F,0xFF,0x53,0x4D,0x42,0x72,0,0,0,0,0x18,0x01,0xC8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x2F,0x4B,0,0,0,0,0x00,0x0C,0x00,0x02) +
        [Text.Encoding]::ASCII.GetBytes('NT LM 0.12') + [byte[]](0x00)
    $v1 = 'disabled'
    $c = Connect-PvTcp $Ip $Port
    if ($c) {
        try {
            $s = $c.GetStream(); [void](Send-PvBytes $s $smb1); $resp = Read-PvStream $s 3000 300 4096
            if ($resp.Length -ge 39 -and $resp[4] -eq 0xFF -and $resp[5] -eq 0x53 -and $resp[8] -eq 0x72 -and [BitConverter]::ToUInt32($resp, 9) -eq 0 -and [BitConverter]::ToUInt16($resp, 37) -ne 0xFFFF) { $v1 = 'enabled' }
        } catch { } finally { $c.Close() }
    } else { return $null }
    $L.Add(('{0,-22}: {1}' -f 'SMBv1 (NT LM 0.12)', $v1))
    $hdr = [byte[]](0xFE,0x53,0x4D,0x42,0x40,0x00,0x00,0x00,0,0,0,0,0x00,0x00,0x01,0x00) + (New-Object byte[] 48)
    $guid = [Guid]::NewGuid().ToByteArray()
    $body = [byte[]](0x24,0x00,0x04,0x00,0x01,0x00,0x00,0x00,0,0,0,0) + $guid + (New-Object byte[] 8) + [byte[]](0x02,0x02,0x10,0x02,0x00,0x03,0x02,0x03)
    $pkt = [byte[]](0x00,0x00,0x00,[byte]($hdr.Length + $body.Length)) + $hdr + $body
    $c = Connect-PvTcp $Ip $Port
    if ($c) {
        try {
            $s = $c.GetStream(); [void](Send-PvBytes $s $pkt); $resp = Read-PvStream $s 3000 300 4096
            if ($resp.Length -ge 74 -and $resp[4] -eq 0xFE -and $resp[5] -eq 0x53) {
                $sec = [BitConverter]::ToUInt16($resp, 70); $dia = [BitConverter]::ToUInt16($resp, 72)
                $dn = @{ 0x0202 = '2.0.2'; 0x0210 = '2.1'; 0x0300 = '3.0'; 0x0302 = '3.0.2'; 0x0311 = '3.1.1'; 0x02FF = '2.x (wildcard)' }[[int]$dia]
                if (-not $dn) { $dn = '0x{0:X4}' -f $dia }
                $L.Add(('{0,-22}: {1}' -f 'SMB2/3 dialect', $dn))
                $L.Add(('{0,-22}: 0x{1:X2}' -f 'Security mode', $sec))
                if ($sec -band 0x2) { $L.Add(('{0,-22}: {1}' -f 'Message signing', 'enabled and required')) }
                elseif ($sec -band 0x1) { $L.Add(('{0,-22}: {1}' -f 'Message signing', 'enabled but not required')) }
                else { $L.Add(('{0,-22}: {1}' -f 'Message signing', 'disabled')) }
            } else { $L.Add(('{0,-22}: {1}' -f 'SMB2/3', 'no negotiate response')) }
        } catch { } finally { $c.Close() }
    }
    return ($L -join "`n")
}

function Invoke-PvCheckSmb($Svc) {
    $r = New-PvResult 'smb' $Svc
    $rep = Get-PvSmbReport $Svc.host ([int]$Svc.port)
    if (-not $rep) { $r.error = 'SMB port not reachable'; return $r }
    $out = Add-PvStep $r "Test-PvSmb -Target $($Svc.host) -Port $($Svc.port)" $rep
    Add-PvTested $r 'smb_v1' '^SMBv1 \(NT LM 0\.12\)\s+: disabled'
    Add-PvTested $r 'smb_signing' '^Message signing\s+: enabled and required'
    if (Test-Rx $out '^SMBv1 \(NT LM 0\.12\)\s+: enabled') { Add-PvIssue $r 'smb_v1' @('^SMBv1 \(NT LM 0\.12\)\s+: enabled') }
    if (Test-Rx $out '^Message signing\s+: (enabled but not required|disabled)') { Add-PvIssue $r 'smb_signing' @('^Message signing\s+: (enabled but not required|disabled)') }
    return $r
}

function Get-PvRdpProbe([string]$Ip, [int]$Port, [int]$Req) {
    $pkt = [byte[]](0x03,0x00,0x00,0x13,0x0E,0xE0,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x08,0x00,[byte]$Req,0x00,0x00,0x00)
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return 'connection failed' }
    try {
        $s = $c.GetStream(); [void](Send-PvBytes $s $pkt); $resp = Read-PvStream $s 4000 300 1024
        if ($resp.Length -lt 11) { return 'no response' }
        if ($resp.Length -lt 19) { return 'accepted (legacy server, no negotiation)' }
        $type = $resp[11]; $val = [BitConverter]::ToUInt32($resp, 15)
        $sel = @{ 0 = 'PROTOCOL_RDP'; 1 = 'PROTOCOL_SSL'; 2 = 'PROTOCOL_HYBRID'; 8 = 'PROTOCOL_HYBRID_EX' }
        $fail = @{ 1 = 'SSL_REQUIRED_BY_SERVER'; 2 = 'SSL_NOT_ALLOWED_BY_SERVER'; 3 = 'SSL_CERT_NOT_ON_SERVER'; 4 = 'INCONSISTENT_FLAGS'; 5 = 'HYBRID_REQUIRED_BY_SERVER'; 6 = 'SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER' }
        if ($type -eq 0x02) {
            $n = $sel[[int]$val]; if (-not $n) { $n = "0x{0:X}" -f $val }
            if ($Req -eq 3) { return "selected $n" } elseif ([int]$val -eq $Req) { return "accepted ($n)" } else { return "server selected $n" }
        }
        if ($type -eq 0x03) { $n = $fail[[int]$val]; if (-not $n) { $n = "0x{0:X}" -f $val }; return "refused ($n)" }
        return 'unexpected response'
    } catch { return 'error' } finally { $c.Close() }
}

function Invoke-PvCheckRdp($Svc) {
    $r = New-PvResult 'rdp' $Svc
    $L = @(('{0,-30}: {1}:{2}' -f 'Target', $Svc.host, $Svc.port),
        ('{0,-30}: {1}' -f 'Standard RDP Security (0x00)', (Get-PvRdpProbe $Svc.host ([int]$Svc.port) 0)),
        ('{0,-30}: {1}' -f 'TLS without CredSSP (0x01)', (Get-PvRdpProbe $Svc.host ([int]$Svc.port) 1)),
        ('{0,-30}: {1}' -f 'CredSSP / NLA (0x03)', (Get-PvRdpProbe $Svc.host ([int]$Svc.port) 3)))
    $out = Add-PvStep $r "Test-PvRdp -Target $($Svc.host) -Port $($Svc.port)" ($L -join "`n")
    if (Test-Rx $out '0x00\)\s+: connection failed') { $r.error = 'RDP not reachable'; return $r }
    Add-PvTested $r 'rdp_nla' '(HYBRID_REQUIRED_BY_SERVER|SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER)'
    if (Test-Rx $out '^(Standard RDP Security|TLS without CredSSP).*: accepted') { Add-PvIssue $r 'rdp_nla' @('^(Standard RDP Security|TLS without CredSSP).*: accepted') }
    return $r
}

$Script:WeakSsh = '(diffie-hellman-group1-|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|gss-.*sha1|^ssh-dss$|^ssh-rsa$|arcfour|3des|blowfish|cast128|-cbc|hmac-md5|^hmac-sha1(-96)?$|umac-64@|hmac-ripemd|rijndael)'

function Get-PvSshReport([string]$Ip, [int]$Port) {
    $c = Connect-PvTcp $Ip $Port
    if (-not $c) { return $null }
    try {
        $s = $c.GetStream()
        $raw = Read-PvStream $s 3000 500 4096
        $text = ConvertTo-PvText $raw
        $bm = Get-Rx $text '^(SSH-[^\r\n]+)'
        if (-not $bm) { return "Banner        : (none)`n" + $text }
        $banner = $bm.Groups[1].Value
        [void](Send-PvText $s "SSH-2.0-PieVa_VA`r`n")
        $nl = $text.IndexOf("`n", $bm.Index) + 1
        $rest = New-Object Collections.Generic.List[byte]
        if ($nl -gt 0 -and $nl -lt $raw.Length) { $rest.AddRange([byte[]]$raw[$nl..($raw.Length - 1)]) }
        if ($rest.Count -lt 6) { $rest.AddRange([byte[]](Read-PvStream $s 3000 500 65536)) }
        $d = $rest.ToArray()
        $L = New-Object Collections.Generic.List[string]
        $L.Add("Banner        : $banner")
        if ($d.Length -lt 22 -or $d[5] -ne 20) { $L.Add('KEXINIT       : not received'); return ($L -join "`n") }
        $pos = 6 + 16
        $labels = @('kex', 'key', 'enc', 'enc_s2c', 'mac', 'mac_s2c')
        $lists = @{}
        for ($i = 0; $i -lt 6; $i++) {
            $len = ([int]$d[$pos] -shl 24) -bor ([int]$d[$pos + 1] -shl 16) -bor ([int]$d[$pos + 2] -shl 8) -bor [int]$d[$pos + 3]
            $pos += 4
            $lists[$labels[$i]] = $Script:Latin1.GetString($d, $pos, $len) -split ','
            $pos += $len
        }
        foreach ($t in @('kex', 'key', 'enc', 'mac')) {
            foreach ($a in $lists[$t]) {
                if (-not $a) { continue }
                $tag = ''; if ($a -match $Script:WeakSsh -and $a -notmatch '^(kex-strict|ext-info)') { $tag = '-- [weak]' }
                $L.Add(('({0}) {1,-44} {2}' -f $t, $a, $tag).TrimEnd())
            }
        }
        $strict = 'no'; if ($lists['kex'] -contains 'kex-strict-s-v00@openssh.com') { $strict = 'yes' }
        $L.Add("Strict KEX (Terrapin countermeasure): $strict")
        return ($L -join "`n")
    } catch { return $null } finally { $c.Close() }
}

function Invoke-PvCheckSsh($Svc) {
    $r = New-PvResult 'ssh' $Svc
    $rep = Get-PvSshReport $Svc.host ([int]$Svc.port)
    if (-not $rep) { $r.error = 'SSH not reachable'; return $r }
    $out = Add-PvStep $r "Test-PvSsh -Target $(Get-PvTarget $Svc) -Port $($Svc.port)" $rep
    if (Test-Rx $out '^\((kex|key|enc|mac)\) ') {
        Add-PvTested $r 'ssh_weak_algos' '^\((kex|key|enc|mac)\) '
        Add-PvTested $r 'ssh_terrapin' '^Strict KEX.*: yes'
        $weak = @(Get-RxAll $out '^\(\w+\) (\S+)\s+-- \[weak\]' | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
        if ($weak.Count) { Add-PvIssue $r 'ssh_weak_algos' @('-- \[weak\]') ($weak -join ', ') }
        if ((Test-Rx $out '(chacha20-poly1305@openssh\.com|-etm@openssh\.com)') -and (Test-Rx $out '^Strict KEX.*: no')) {
            Add-PvIssue $r 'ssh_terrapin' @('(chacha20-poly1305@openssh\.com|-etm@openssh\.com)', '^Strict KEX.*: no')
        }
    }
    Add-PvTested $r 'ssh_banner' '^Banner'
    $b = Get-Rx $out '^Banner\s+: SSH-\d\.\d+-(.+)$'
    if ($b -and $b.Groups[1].Value -match '\d') { Add-PvIssue $r 'ssh_banner' @('^Banner') $b.Groups[1].Value.Trim() }
    return $r
}

# ------------------------------------------------------------------------------------------------ FTP / SMTP / cleartext
function Invoke-PvCheckFtp($Svc) {
    $r = New-PvResult 'ftp' $Svc
    $t1 = Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('AUTH TLS')
    $t2 = Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('USER anonymous', 'PASS pieva@example.com', 'QUIT') -NoBanner
    $out = Add-PvStep $r "Test-PvFtp -Target $($Svc.host) -Port $($Svc.port)" ($t1.TrimEnd() + "`n" + $t2)
    if ($out -match '^Connection to .* failed') { $r.error = 'FTP not reachable'; return $r }
    Add-PvTested $r 'ftp_anon' '^530'
    Add-PvTested $r 'ftp_cleartext' '^234'
    Add-PvTested $r 'banner_version' '^220[ -]'
    if (Test-Rx $t2 '^230') { Add-PvIssue $r 'ftp_anon' @('^230') }
    if (Test-Rx $t1 '^(500|502|504|530|534)\b') { Add-PvIssue $r 'ftp_cleartext' @('^(500|502|504|530|534)\b') }
    $ban = Get-Rx $t1 '^220[ -](.*)$'
    if ($ban -and $ban.Groups[1].Value -match '\d+\.\d+') { Add-PvIssue $r 'banner_version' @('^220[ -]') $ban.Groups[1].Value.Trim() }
    return $r
}

function Invoke-PvCheckSmtp($Svc) {
    $r = New-PvResult 'smtp' $Svc
    $o = Add-PvStep $r "Test-PvSmtp -Target $($Svc.host) -Port $($Svc.port)" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('EHLO pieva.local', 'VRFY root', 'QUIT') 2500)
    if (-not (Test-Rx $o '^220')) { $r.error = 'No SMTP greeting'; return $r }
    Add-PvTested $r 'smtp_notls' '^250[- ]STARTTLS'
    Add-PvTested $r 'smtp_vrfy' '^(502|550|500|252 2\.\d\.\d Cannot)'
    Add-PvTested $r 'smtp_auth_clear' '^250[- ]STARTTLS'
    Add-PvTested $r 'banner_version' '^220[- ]'
    if (-not (Test-Rx $o '^250[- ]STARTTLS')) { Add-PvIssue $r 'smtp_notls' @('^250[- ]') }
    if (Test-Rx $o '^250[- ]AUTH.*\b(PLAIN|LOGIN)\b') { Add-PvIssue $r 'smtp_auth_clear' @('^250[- ]AUTH') }
    if (Test-Rx $o '^(250|251|252)[ -](2\.\d\.\d\s+)?\S*(root|<)') { Add-PvIssue $r 'smtp_vrfy' @('^(250|251|252)[ -]') }
    $ban = Get-Rx $o '^220[- ](.*)$'
    if ($ban -and $ban.Groups[1].Value -match '(\d+\.\d+|Postfix|Exim|Sendmail|Microsoft ESMTP|Exchange)') { Add-PvIssue $r 'banner_version' @('^220[- ]') $ban.Groups[1].Value.Trim() }
    return $r
}

function Invoke-PvCheckCleartext($Svc) {
    $r = New-PvResult 'cleartext' $Svc
    switch ($Svc.name) {
        'telnet' {
            $o = Add-PvStep $r "Test-NetConnection -ComputerName $($Svc.host) -Port $($Svc.port); Get-PvBanner -Target $($Svc.host) -Port $($Svc.port)" (
                "TcpTestSucceeded : True`nConnected to $($Svc.host):$($Svc.port) (telnet)`n" + ((Invoke-PvTranscript $Svc.host ([int]$Svc.port) @()) -replace '[^\x09\x0A\x20-\x7E]', ''))
            Add-PvIssue $r 'telnet' @('^(TcpTestSucceeded|Connected to)')
        }
        'pop3' {
            $o = Add-PvStep $r "Test-PvPop3 -Target $($Svc.host) -Port $($Svc.port)" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('CAPA', 'QUIT'))
            Add-PvTested $r 'mail_cleartext' '^STLS'
            if (-not (Test-Rx $o '^STLS')) { Add-PvIssue $r 'mail_cleartext' @('^\+OK') }
        }
        'imap' {
            $o = Add-PvStep $r "Test-PvImap -Target $($Svc.host) -Port $($Svc.port)" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('a1 CAPABILITY', 'a2 LOGOUT'))
            Add-PvTested $r 'mail_cleartext' 'STARTTLS'
            if (-not (Test-Rx $o 'STARTTLS')) { Add-PvIssue $r 'mail_cleartext' @('CAPABILITY') }
            elseif (-not (Test-Rx $o 'LOGINDISABLED')) { Add-PvIssue $r 'mail_plain_login' @('CAPABILITY') }
        }
        default { $r.status = 'N/A' }
    }
    return $r
}

# ------------------------------------------------------------------------------------------------ LDAP
function Invoke-PvCheckLdap($Svc) {
    $r = New-PvResult 'ldap' $Svc
    try { Add-Type -AssemblyName System.DirectoryServices.Protocols -ErrorAction Stop } catch { $r.error = 'System.DirectoryServices.Protocols not available'; return $r }
    $srv = "$($Svc.host):$($Svc.port)"
    $L = New-Object Collections.Generic.List[string]
    $L.Add(('{0,-22}: {1}' -f 'LDAP server', $srv))
    $isAd = $false; $base = ''
    try {
        $conn = New-Object DirectoryServices.Protocols.LdapConnection($srv)
        $conn.AuthType = [DirectoryServices.Protocols.AuthType]::Anonymous
        $conn.SessionOptions.ProtocolVersion = 3
        $conn.Timeout = [TimeSpan]::FromSeconds(15)
        $conn.Bind()
        $L.Add(('{0,-22}: {1}' -f 'Anonymous bind', 'success'))
        $req = New-Object DirectoryServices.Protocols.SearchRequest('', '(objectClass=*)', 'Base', @('defaultNamingContext', 'namingContexts', 'dnsHostName', 'domainFunctionality'))
        $res = $conn.SendRequest($req)
        $e = $res.Entries[0]
        foreach ($a in @('defaultNamingContext', 'dnsHostName', 'domainFunctionality')) {
            if ($e.Attributes.Contains($a)) { $v = [string]$e.Attributes[$a][0]; $L.Add(('{0,-22}: {1}' -f $a, $v)); if ($a -eq 'defaultNamingContext') { $base = $v }; if ($a -eq 'domainFunctionality') { $isAd = $true } }
        }
        if (-not $base -and $e.Attributes.Contains('namingContexts')) { $base = [string]$e.Attributes['namingContexts'][0] }
        if ($base) {
            try {
                $req2 = New-Object DirectoryServices.Protocols.SearchRequest($base, '(objectClass=*)', 'Subtree', @('dn'))
                $req2.SizeLimit = 15
                $res2 = $conn.SendRequest($req2)
                $L.Add(('{0,-22}: {1} entries returned (base {2})' -f 'Subtree search', $res2.Entries.Count, $base))
                foreach ($x in $res2.Entries) { $L.Add("dn: $($x.DistinguishedName)") }
            } catch [DirectoryServices.Protocols.DirectoryOperationException] {
                $L.Add(('{0,-22}: {1}' -f 'Subtree search', $_.Exception.Message))
                foreach ($x in $_.Exception.Response.Entries) { $L.Add("dn: $($x.DistinguishedName)") }
            } catch { $L.Add(('{0,-22}: {1}' -f 'Subtree search', $_.Exception.Message)) }
        }
        $conn.Dispose()
    } catch { $L.Add(('{0,-22}: {1}' -f 'Anonymous bind', $_.Exception.Message)) }
    $o = Add-PvStep $r "Test-PvLdap -Server $srv -Anonymous" ($L -join "`n")
    if (Test-Rx $o 'server is unavailable|not reachable') { $r.error = 'LDAP not reachable'; return $r }
    Add-PvTested $r 'ldap_anon' '(successful bind must be completed|Operations error|0 entries returned|Anonymous bind\s+: (?!success))'
    $n = Get-Rx $o 'Subtree search\s+: (\d+) entries'
    if ($n -and [int]$n.Groups[1].Value -gt 0) { Add-PvIssue $r 'ldap_anon' @('^(dn:|Subtree search)') "$($n.Groups[1].Value)+ objects readable under $base" }
    if ($isAd) {
        $msg = ''
        try {
            $c2 = New-Object DirectoryServices.Protocols.LdapConnection($srv)
            $c2.AuthType = [DirectoryServices.Protocols.AuthType]::Basic
            $c2.SessionOptions.ProtocolVersion = 3
            $c2.Bind((New-Object Net.NetworkCredential('pieva-probe@invalid.local', 'PieVa-Invalid-1')))
            $msg = 'bind succeeded (unexpected)'
        } catch [DirectoryServices.Protocols.LdapException] { $msg = "$($_.Exception.ErrorCode) $($_.Exception.Message) $($_.Exception.ServerErrorMessage)" }
        catch { $msg = $_.Exception.Message }
        $o2 = Add-PvStep $r "Test-PvLdap -Server $srv -SimpleBind 'pieva-probe@invalid.local'" ('{0,-22}: {1}' -f 'Simple bind (cleartext)', $msg.Trim())
        Add-PvTested $r 'ldap_signing' '(^.*\b8\b|strong|Stronger)'
        if (Test-Rx $o2 '\b49\b|invalid credentials|credential is invalid') { Add-PvIssue $r 'ldap_signing' @('Simple bind') 'Simple bind over cleartext LDAP processed (no strongerAuthRequired)' }
    }
    return $r
}

# ------------------------------------------------------------------------------------------------ DNS / SNMP (UDP)
$Script:DnsQuery = [byte[]](0x50,0x56,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x03) + [Text.Encoding]::ASCII.GetBytes('www') +
    [byte[]](0x07) + [Text.Encoding]::ASCII.GetBytes('example') + [byte[]](0x03) + [Text.Encoding]::ASCII.GetBytes('com') + [byte[]](0x00,0x00,0x01,0x00,0x01)

function Invoke-PvCheckDns($Svc) {
    $resp = Send-PvUdp $Svc.host 53 $Script:DnsQuery 1500
    if ($resp.Length -lt 12) { return $null }   # no DNS server answering on UDP 53
    $r = New-PvResult 'dns' $Svc
    if ($Script:NsLookup) {
        $o = Add-PvStep $r "nslookup -timeout=3 -retry=1 www.example.com $($Svc.host)" ((& $Script:NsLookup '-timeout=3' '-retry=1' 'www.example.com' $Svc.host 2>&1 | Out-String))
    } else {
        $flags = ($resp[2] * 256) + $resp[3]; $an = ($resp[6] * 256) + $resp[7]; $rc = $flags -band 0xF
        $o = Add-PvStep $r "Resolve-PvDns -Server $($Svc.host) -Name www.example.com -Recurse" ("rcode  : $rc`nRA     : $([bool]($flags -band 0x80))`nanswers: $an" + $(if ($an -gt 0 -and ($flags -band 0x80)) { "`nNon-authoritative answer" } else { '' }))
    }
    Add-PvTested $r 'dns_recursion' '(Query refused|REFUSED|Server failed|SERVFAIL|RA\s+: False)'
    if ((Test-Rx $o 'Non-authoritative answer') -or ((Test-Rx $o '^Name:\s+www\.example\.com') -and -not (Test-Rx $o 'refused|REFUSED'))) {
        Add-PvIssue $r 'dns_recursion' @('(Non-authoritative answer|^Name:\s+www\.example\.com|^Address(es)?:\s+\d+\.\d+\.\d+\.\d+$)')
    }
    if ($Script:NsLookup) {
        $o2 = Add-PvStep $r "nslookup -type=txt -class=chaos version.bind $($Svc.host)" ((& $Script:NsLookup '-type=txt' '-class=chaos' 'version.bind' $Svc.host 2>&1 | Out-String))
        Add-PvTested $r 'dns_version' '(REFUSED|refused|NOTIMP|Not implemented|Server failed|can.t find)'
        $v = Get-Rx $o2 'text =\s*"([^"]+)"'
        if ($v -and $v.Groups[1].Value -notmatch '(refused|none|unknown|not)') { Add-PvIssue $r 'dns_version' @('"[^"]*\d[^"]*"', 'text =') $v.Groups[1].Value }
    }
    return $r
}

function New-PvSnmpGet([string]$Community, [int]$ReqId) {
    $oid = [byte[]](0x06,0x08,0x2B,0x06,0x01,0x02,0x01,0x01,0x01,0x00)
    $vb = [byte[]](0x30, ($oid.Length + 2)) + $oid + [byte[]](0x05,0x00)
    $vbl = [byte[]](0x30, $vb.Length) + $vb
    $rid = [BitConverter]::GetBytes([int]$ReqId); [Array]::Reverse($rid)
    $pduBody = [byte[]](0x02,0x04) + $rid + [byte[]](0x02,0x01,0x00,0x02,0x01,0x00) + $vbl
    $pdu = [byte[]](0xA0, $pduBody.Length) + $pduBody
    $cb = [Text.Encoding]::ASCII.GetBytes($Community)
    $msgBody = [byte[]](0x02,0x01,0x00,0x04,$cb.Length) + $cb + $pdu
    return ,([byte[]](0x30, $msgBody.Length) + $msgBody)
}

function Invoke-PvCheckSnmp($Svc) {
    $communities = @('public', 'private', 'community', 'manager', 'admin', 'cisco', 'default', 'snmp', 'monitor', 'read', 'write',
        'secret', 'system', 'test', 'guest', 'router', 'switch', 'network', 'security', 'internal', 'c0nfig', 'ILMI', 'tivoli', 'openview')
    $u = New-Object Net.Sockets.UdpClient
    $found = @{}
    try {
        $u.Connect($Svc.host, 161); $u.Client.ReceiveTimeout = 2500
        $i = 1000
        foreach ($c in $communities) { $p = New-PvSnmpGet $c $i; [void]$u.Send($p, $p.Length); $i++; Start-Sleep -Milliseconds 20 }
        $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
        while ($true) {
            try { $d = $u.Receive([ref]$ep) } catch { break }
            if ($d.Length -lt 10 -or $d[0] -ne 0x30) { continue }
            $pos = 2; if ($d[1] -band 0x80) { $pos = 2 + ($d[1] -band 0x7F) }
            $pos += 3
            if ($d[$pos] -ne 0x04) { continue }
            $cl = $d[$pos + 1]; $comm = [Text.Encoding]::ASCII.GetString($d, $pos + 2, $cl)
            $txt = ConvertTo-PvText $d
            $descr = ''
            $k = $txt.IndexOf([string][char]0x2B + [char]0x06 + [char]0x01 + [char]0x02 + [char]0x01 + [char]0x01 + [char]0x01 + [char]0x00)
            if ($k -ge 0 -and ($k + 9) -lt $d.Length -and $d[$k + 8] -eq 0x04) { $dl = $d[$k + 9]; if ($dl -band 0x80) { $dl = $d[$k + 10]; $k++ }; $descr = $Script:Latin1.GetString($d, $k + 10, [math]::Min($dl, $d.Length - $k - 10)) }
            $found[$comm] = $descr
        }
    } catch { } finally { $u.Close() }
    if (-not $found.Count) { return $null }
    $r = New-PvResult 'snmp' $Svc
    $L = @("Target     : $($Svc.host):161/udp", "Tested     : $($communities.Count) community strings (SNMPv1 GetRequest sysDescr.0)")
    foreach ($k in $found.Keys) { $L += ("Community '{0}' : VALID  sysDescr = {1}" -f $k, ($found[$k] -replace '[\r\n]+', ' ')) }
    [void](Add-PvStep $r "Test-PvSnmp -Target $($Svc.host) -Community $($communities -join ',')" ($L -join "`n"))
    Add-PvIssue $r 'snmp_default' @(": VALID") (($found.Keys) -join ', ')
    return $r
}

# ------------------------------------------------------------------------------------------------ databases / NoSQL / containers / misc
function Invoke-PvCheckMssql($Svc) {
    $r = New-PvResult 'mssql' $Svc
    $resp = Send-PvUdp $Svc.host 1434 ([byte[]](0x02)) 2500
    if ($resp.Length -lt 4) { $r.status = 'N/A'; [void]$r.notes.Add('SQL Browser (UDP 1434) did not respond'); return $r }
    $txt = $Script:Latin1.GetString($resp, 3, $resp.Length - 3)
    $parts = $txt.Split(';'); $L = @("SQL Browser: $($Svc.host):1434/udp")
    for ($i = 0; $i + 1 -lt $parts.Count; $i += 2) { if ($parts[$i]) { $L += ('{0,-13}: {1}' -f $parts[$i], $parts[$i + 1]) } }
    $o = Add-PvStep $r "Get-PvSqlBrowser -Target $($Svc.host)" ($L -join "`n")
    $v = Get-Rx $o '^Version\s+: (\d+)\.(\d+)'
    Add-PvTested $r 'mssql_eol' '^Version\s+:'
    if ($v) {
        Add-PvIssue $r 'mssql_info' @('^(Version|InstanceName|ServerName)\s+:') ((Get-Rx $o '^Version\s+: (.+)$').Groups[1].Value)
        $eol = @{ '9' = '2005'; '10' = '2008/2008 R2'; '11' = '2012'; '12' = '2014'; '13' = '2016' }
        if ($eol.ContainsKey($v.Groups[1].Value)) { Add-PvIssue $r 'mssql_eol' @('^Version\s+:') "SQL Server $($eol[$v.Groups[1].Value])" }
    }
    return $r
}

function Invoke-PvCheckMysql($Svc) {
    $r = New-PvResult 'mysql' $Svc
    $c = Connect-PvTcp $Svc.host ([int]$Svc.port)
    if (-not $c) { $r.error = 'not reachable'; return $r }
    try { $d = Read-PvStream ($c.GetStream()) 3000 300 2048 } finally { $c.Close() }
    if ($d.Length -lt 6) { $r.status = 'N/A'; return $r }
    if ($d[4] -eq 0xFF) { $msg = $Script:Latin1.GetString($d, 7, $d.Length - 7); $o = Add-PvStep $r "Get-PvMysqlGreeting -Target $($Svc.host) -Port $($Svc.port)" "Error    : $msg"; [void]$r.notes.Add('Server restricts remote hosts'); return $r }
    $end = [Array]::IndexOf($d, [byte]0, 5)
    $ver = $Script:Latin1.GetString($d, 5, [math]::Max(0, $end - 5))
    $o = Add-PvStep $r "Get-PvMysqlGreeting -Target $($Svc.host) -Port $($Svc.port)" "Protocol : $($d[4])`nVersion  : $ver"
    Add-PvTested $r 'db_version' '^Version'
    if ($ver -match '\d') { Add-PvIssue $r 'db_version' @('^Version') "MySQL $ver" }
    return $r
}

function Invoke-PvCheckRedis($Svc) {
    $r = New-PvResult 'redis' $Svc
    $o = Add-PvStep $r "Test-PvRedis -Target $($Svc.host) -Port $($Svc.port) -Command 'INFO server'" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('INFO server', 'QUIT') 2000 -NoBanner)
    Add-PvTested $r 'redis_noauth' '(NOAUTH|Authentication required|WRONGPASS|DENIED)'
    if (Test-Rx $o 'redis_version:') { Add-PvIssue $r 'redis_noauth' @('(redis_version:|^os:|redis_mode:)') ((Get-Rx $o 'redis_version:(\S+)').Groups[1].Value) }
    return $r
}

function Invoke-PvCheckMemcached($Svc) {
    $r = New-PvResult 'memcached' $Svc
    $o = Add-PvStep $r "Test-PvMemcached -Target $($Svc.host) -Port $($Svc.port) -Command stats" (Invoke-PvTranscript $Svc.host ([int]$Svc.port) @('stats', 'quit') 2000 -NoBanner)
    Add-PvTested $r 'memcached_open' '(^ERROR|Connection to)'
    if (Test-Rx $o '^STAT version') { Add-PvIssue $r 'memcached_open' @('^STAT (version|pid|uptime|curr_items)') ((Get-Rx $o 'STAT version (\S+)').Groups[1].Value) }
    return $r
}

function Invoke-PvCheckElastic($Svc) {
    $r = New-PvResult 'elasticsearch' $Svc
    $base = (Get-PvUrl $Svc '').TrimEnd('/')
    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '15', "$base/")
    Add-PvTested $r 'es_noauth' '^HTTP/\S+\s+401'
    if ((Test-Rx $o '"cluster_name"') -and (Test-Rx $o '^HTTP/\S+\s+200')) {
        [void](Invoke-PvCurl $r @('-sk', '-m', '15', "$base/_cat/indices?v"))
        Add-PvIssue $r 'es_noauth' @('("cluster_name"|"number"|^health|HTTP/\S+\s+200)')
    } elseif (-not (Test-Rx $o '^HTTP/\S+\s+401')) { $r.status = 'N/A' }
    return $r
}

function Invoke-PvCheckCouch($Svc) {
    $r = New-PvResult 'couchdb' $Svc
    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '15', (Get-PvUrl $Svc '/_all_dbs'))
    Add-PvTested $r 'couch_open' '(^HTTP/\S+\s+40[13]|unauthorized)'
    if ((Test-Rx $o '^HTTP/\S+\s+200') -and (Test-Rx $o '^\[')) { Add-PvIssue $r 'couch_open' @('(^\[|HTTP/\S+\s+200)') }
    return $r
}

function Invoke-PvCheckContainers($Svc) {
    $r = New-PvResult 'containers' $Svc
    $t = Get-PvTarget $Svc; $p = [int]$Svc.port
    if ($p -in 2375, 2376 -or $Svc.name -eq 'docker') {
        $sch = 'http'; if ($p -eq 2376) { $sch = 'https' }
        $o = Invoke-PvCurl $r @('-sk', '-m', '15', "${sch}://${t}:$p/version")
        Add-PvTested $r 'docker_api' '(HTTPS server|401|403|Forbidden)'
        if ($o -match '"ApiVersion"') { Add-PvIssue $r 'docker_api' @('"ApiVersion"') }
    } elseif ($p -eq 6443) {
        $o = Invoke-PvCurl $r @('-sk', '-m', '15', "https://${t}:$p/version")
        if ($o -match '"gitVersion":\s*"([^"]+)"') { Add-PvIssue $r 'k8s_version' @('"gitVersion"') $Matches[1] }
        $o2 = Invoke-PvCurl $r @('-sk', '-m', '15', "https://${t}:$p/api/v1/namespaces")
        Add-PvTested $r 'k8s_anon' '("code":\s*40[13]|Forbidden|Unauthorized)'
        if ($o2 -match '"kind":\s*"NamespaceList"') { Add-PvIssue $r 'k8s_anon' @('"kind":\s*"NamespaceList"') }
    } elseif ($p -in 10250, 10255) {
        $sch = 'https'; if ($p -eq 10255) { $sch = 'http' }
        $o = Invoke-PvCurl $r @('-sk', '-m', '15', "${sch}://${t}:$p/pods")
        Add-PvTested $r 'kubelet_anon' '(Unauthorized|Forbidden)'
        if ($o -match '"kind":\s*"PodList"') { Add-PvIssue $r 'kubelet_anon' @('"kind":\s*"PodList"') }
    }
    if (-not $r.steps.Count) { $r.status = 'N/A' }
    return $r
}

function Invoke-PvCheckVnc($Svc) {
    $r = New-PvResult 'vnc' $Svc
    $c = Connect-PvTcp $Svc.host ([int]$Svc.port)
    if (-not $c) { $r.error = 'not reachable'; return $r }
    $L = @()
    try {
        $s = $c.GetStream(); $ver = ConvertTo-PvText (Read-PvStream $s 3000 300 64)
        $L += "Protocol version : $($ver.Trim())"
        if ($ver -match '^RFB (\d{3})\.(\d{3})') {
            $minor = [int]$Matches[2]
            [void](Send-PvText $s ($ver.Substring(0, 12)))
            $d = Read-PvStream $s 3000 300 256
            $names = @{ 0 = 'Invalid (0)'; 1 = 'None (1)'; 2 = 'VNC Authentication (2)'; 5 = 'RA2 (5)'; 6 = 'RA2ne (6)'; 16 = 'Tight (16)'; 18 = 'TLS (18)'; 19 = 'VeNCrypt (19)'; 30 = 'Apple ARD (30)' }
            $types = @()
            if ($minor -ge 7 -and $d.Length -ge 1) { for ($i = 1; $i -le $d[0] -and $i -lt $d.Length; $i++) { $n = $names[[int]$d[$i]]; if (-not $n) { $n = "Type $($d[$i])" }; $types += $n } }
            elseif ($d.Length -ge 4) { $v = $d[3]; $n = $names[[int]$v]; if (-not $n) { $n = "Type $v" }; $types += $n }
            $L += "Security types   : $($types -join ', ')"
        }
    } catch { } finally { $c.Close() }
    $o = Add-PvStep $r "Test-PvVnc -Target $($Svc.host) -Port $($Svc.port)" ($L -join "`n")
    if (Test-Rx $o 'None \(1\)') { Add-PvIssue $r 'vnc_noauth' @('None \(1\)') }
    elseif (Test-Rx $o 'Security types') { Add-PvIssue $r 'vnc_exposed' @('Security types') }
    return $r
}

function Invoke-PvCheckWinrm($Svc) {
    $r = New-PvResult 'winrm' $Svc
    $sch = 'http'; if ([int]$Svc.port -eq 5986 -or $Svc.tunnel -eq 'ssl') { $sch = 'https' }
    $o = Invoke-PvCurl $r @('-sk', '-i', '-m', '15', '-X', 'POST', '-H', 'Content-Type: application/soap+xml;charset=UTF-8', '-d', '', "${sch}://$(Get-PvTarget $Svc):$($Svc.port)/wsman")
    if (-not (Test-Rx $o 'WWW-Authenticate:\s*(Negotiate|Kerberos|Basic|NTLM)')) { $r.status = 'N/A'; return $r }
    Add-PvTested $r 'winrm_basic' 'WWW-Authenticate:\s*(Negotiate|Kerberos|NTLM)'
    if ($sch -eq 'http') { Add-PvIssue $r 'winrm_http' @('WWW-Authenticate:'); if (Test-Rx $o 'WWW-Authenticate:\s*Basic') { Add-PvIssue $r 'winrm_basic' @('WWW-Authenticate:\s*Basic') } }
    return $r
}

function Invoke-PvCheckVersion($Svc) {
    $r = New-PvResult 'version' $Svc
    $o = Add-PvStep $r "Get-PvBanner -Target $($Svc.host) -Port $($Svc.port)" ("PORT      STATE  SERVICE`n{0,-9} open   {1}`nBanner  : {2}" -f "$($Svc.port)/tcp", $(if ($Svc.name) { $Svc.name } else { 'unknown' }), $Svc.banner)
    Add-PvTested $r 'banner_version' '^Banner'
    if ($Svc.banner -match '\d+\.\d+') { Add-PvIssue $r 'banner_version' @('^Banner') "$($Svc.port)/tcp $($Svc.banner)" }
    else { $r.status = 'N/A' }
    return $r
}

# ------------------------------------------------------------------------------------------------ dispatcher
$Script:VersionCovered = @('ssh', 'http', 'ftp', 'smtp', 'submission', 'mysql', 'ms-sql-s', 'telnet', 'pop3', 'imap')

function Get-PvChecksFor($Svc) {
    $n = $Svc.name; $p = [int]$Svc.port; $list = @()
    if ($Svc.tunnel -eq 'ssl' -and $n -ne 'ms-wbt-server') { $list += 'tls' }
    if ($n -eq 'http' -and $Script:WebExclude -notcontains $p) { $list += 'http', 'cors', 'dirsearch' }
    switch -Regex ($n) {
        '^microsoft-ds$' { $list += 'smb' }
        '^ms-wbt-server$' { $list += 'rdp' }
        '^ssh$' { $list += 'ssh' }
        '^ftp$' { $list += 'ftp' }
        '^(smtp|submission)$' { $list += 'smtp' }
        '^(telnet|pop3|imap)$' { $list += 'cleartext' }
        '^ldap$' { $list += 'ldap' }
        '^ms-sql-s$' { $list += 'mssql' }
        '^mysql$' { $list += 'mysql' }
        '^redis$' { $list += 'redis' }
        '^memcache$' { $list += 'memcached' }
        '^elasticsearch$' { $list += 'elasticsearch' }
        '^couchdb$' { $list += 'couchdb' }
        '^(docker|kubernetes|kubelet)$' { $list += 'containers' }
        '^vnc$' { $list += 'vnc' }
        '^wsmans?$' { $list += 'winrm' }
    }
    if ($p -eq 445 -and $list -notcontains 'smb') { $list += 'smb' }
    if ($p -eq 3389 -and $list -notcontains 'rdp') { $list += 'rdp' }
    if ($Script:VersionCovered -notcontains $n -and $Svc.banner -match '\d+\.\d+') { $list += 'version' }
    return $list
}

function Invoke-PvCheck([string]$Name, $Svc) {
    switch ($Name) {
        'tls' { return Invoke-PvCheckTls $Svc }           'http' { return Invoke-PvCheckHttp $Svc }
        'cors' { return Invoke-PvCheckCors $Svc }         'smb' { return Invoke-PvCheckSmb $Svc }
        'rdp' { return Invoke-PvCheckRdp $Svc }           'ssh' { return Invoke-PvCheckSsh $Svc }
        'ftp' { return Invoke-PvCheckFtp $Svc }           'smtp' { return Invoke-PvCheckSmtp $Svc }
        'cleartext' { return Invoke-PvCheckCleartext $Svc } 'ldap' { return Invoke-PvCheckLdap $Svc }
        'dns' { return Invoke-PvCheckDns $Svc }           'snmp' { return Invoke-PvCheckSnmp $Svc }
        'mssql' { return Invoke-PvCheckMssql $Svc }       'mysql' { return Invoke-PvCheckMysql $Svc }
        'redis' { return Invoke-PvCheckRedis $Svc }       'memcached' { return Invoke-PvCheckMemcached $Svc }
        'elasticsearch' { return Invoke-PvCheckElastic $Svc } 'couchdb' { return Invoke-PvCheckCouch $Svc }
        'containers' { return Invoke-PvCheckContainers $Svc } 'vnc' { return Invoke-PvCheckVnc $Svc }
        'winrm' { return Invoke-PvCheckWinrm $Svc }       'version' { return Invoke-PvCheckVersion $Svc }
        'dirsearch' { return Invoke-PvCheckDirsearch $Svc }
    }
}

# ------------------------------------------------------------------------------------------------ content discovery (dirsearch-style) + directory listing
$Script:WebWordlist = @(
    'admin/', 'administrator/', 'admin.php', 'admin/login', 'login', 'login.php', 'login.aspx', 'portal/', 'dashboard/', 'console/',
    'manager/html', 'phpmyadmin/', 'pma/', 'adminer.php', 'wp-admin/', 'wp-login.php', 'wp-content/', 'wp-includes/', 'wp-json/',
    'backup/', 'backups/', 'bak/', 'old/', 'temp/', 'tmp/', 'test/', 'tests/', 'dev/', 'staging/', 'demo/', 'files/', 'upload/', 'uploads/',
    'images/', 'img/', 'css/', 'js/', 'static/', 'assets/', 'media/', 'docs/', 'doc/', 'documents/', 'download/', 'downloads/', 'data/',
    'db/', 'database/', 'sql/', 'logs/', 'log/', 'private/', 'secret/', 'storage/', 'vendor/', 'node_modules/', 'include/', 'includes/',
    'lib/', 'cgi-bin/', 'scripts/', 'config/', 'conf/', 'settings/', 'api/', 'api/v1/', 'api/v2/', 'swagger/', 'swagger-ui.html',
    'swagger-ui/', 'swagger.json', 'openapi.json', 'api-docs', 'v2/api-docs', 'v3/api-docs', 'graphql', 'actuator', 'actuator/health',
    'actuator/env', 'actuator/heapdump', 'metrics', 'health', 'status', 'server-status', 'server-info', 'phpinfo.php', 'info.php',
    'test.php', 'debug/', 'trace.axd', 'elmah.axd', 'web.config', 'web.config.bak', '.htaccess', '.htpasswd', '.env', '.env.bak',
    '.git/', '.git/config', '.git/HEAD', '.svn/', '.svn/entries', '.hg/', '.DS_Store', '.bash_history', '.ssh/', 'id_rsa',
    'backup.zip', 'backup.tar.gz', 'backup.sql', 'db.sql', 'dump.sql', 'database.sql', 'site.zip', 'www.zip', 'web.zip',
    'index.php.bak', 'index.bak', 'config.php.bak', 'config.bak', 'config.json', 'config.yml', 'settings.py', 'composer.json',
    'package.json', 'robots.txt', 'sitemap.xml', 'crossdomain.xml', 'clientaccesspolicy.xml', '.well-known/security.txt',
    'jenkins/', 'script', 'jmx-console/', 'web-console/', 'invoker/', 'solr/', 'kibana/', 'grafana/', 'owa/', 'ecp/', 'remote/',
    'webdav/', 'aspnet_client/', 'iisstart.htm', 'examples/', 'docs/api/', 'xmlrpc.php', 'readme.html', 'README.md', 'CHANGELOG.md'
)
$Script:SensitiveRx = '(\.git|\.env|\.svn|\.hg|\.DS_Store|\.ssh|id_rsa|backup|\.bak|\.old|\.sql|\.zip|\.tar|phpinfo|info\.php|server-status|server-info|web\.config|wp-config|swagger|api-docs|openapi|actuator|heapdump|\.htpasswd|\.htaccess|config\.(php|json|yml)|elmah|trace\.axd|\.bash_history|jmx-console|web-console|invoker)'
$Script:ListingRx = '(<title>Index of|Directory Listing For|\[To Parent Directory\]|Parent Directory</a>)'

function Get-PvHttpQuick([string]$Url) {
    $t = Invoke-PvRawHttp @('-sk', '-i', '-X', 'GET', $Url)
    if (-not $t) { return $null }
    $m = [regex]::Match($t, '^HTTP/\S+\s+(\d{3})')
    if (-not $m.Success) { return $null }
    $parts = $t -split "`r`n`r`n", 2
    $body = ''; if ($parts.Count -gt 1) { $body = $parts[1] }
    $loc = ''; $lm = [regex]::Match($parts[0], '(?im)^Location:\s*(\S+)'); if ($lm.Success) { $loc = $lm.Groups[1].Value }
    return @{ code = [int]$m.Groups[1].Value; len = $body.Length; body = $body; location = $loc }
}

function Format-PvSize([int]$n) { if ($n -ge 1048576) { return ('{0}MB' -f [math]::Round($n / 1048576)) } elseif ($n -ge 1024) { return ('{0}KB' -f [math]::Round($n / 1024)) } else { return "${n}B" } }

function Invoke-PvCheckDirsearch($Svc) {
    $r = New-PvResult 'dirsearch' $Svc
    $base = (Get-PvUrl $Svc '/')
    $words = $Script:WebWordlist
    if ($Wordlist -and (Test-Path $Wordlist)) { $words = @(Get-Content $Wordlist | Where-Object { $_.Trim() -and -not $_.StartsWith('#') }) }
    $started = Get-PvNow
    $found = New-Object Collections.ArrayList
    $lines = New-Object Collections.Generic.List[string]
    $real = Get-Command dirsearch -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($real) {
        # real dirsearch installed (pip install dirsearch) -> use it
        $dargs = @('-u', $base, '-q', '--no-color', '-i', '200,301,302,401,403', '--exclude-sizes=0B', '--max-time=1200')
        if ($Script:SocMode) { $dargs += @('-t', '5', '--delay=0.1') } else { $dargs += @('-t', '25') }
        if ($Script:UA) { $dargs += @('--user-agent', $Script:UA) }
        if ($Wordlist) { $dargs += @('-w', $Wordlist) }
        $out = (& $real.Source @dargs 2>&1 | Out-String) -replace "`r", '' -replace '\x1b\[[0-9;]*m', ''
        [void](Add-PvStep $r ('dirsearch ' + (($dargs | ForEach-Object { Format-PvArg $_ }) -join ' ')) $out $started)
        foreach ($m in (Get-RxAll $out '^\[?[\d:]*\]?\s*(200|301|302|401|403)\s+-\s+(\S+)\s+-\s+(\S+)(?:\s+->\s+REDIRECTS TO:\s*(\S+))?')) {
            [void]$found.Add(@{ url = $m.Groups[3].Value; code = [int]$m.Groups[1].Value; body = ''; location = $m.Groups[4].Value })
        }
        $words = @()
    } else {
        $junk = Get-PvHttpQuick ($base + 'pieva-' + [guid]::NewGuid().ToString('N').Substring(0, 10))
        if (-not $junk) { $r.error = 'No HTTP response'; return $r }
    }
    foreach ($w in $words) {
        $u = $base + $w.TrimStart('/')
        $h = Get-PvHttpQuick $u
        if ($Script:SocMode) { Start-Sleep -Milliseconds 100 }
        if (-not $h -or $h.code -eq 404 -or $h.code -ge 500) { continue }
        if ($h.code -eq $junk.code -and [math]::Abs($h.len - $junk.len) -le 32) { continue }   # soft-404 / catch-all
        if ($h.code -notin 200, 301, 302, 401, 403) { continue }
        $line = '[{0}] {1} - {2,6} - {3}' -f (Get-Date -Format 'HH:mm:ss'), $h.code, (Format-PvSize $h.len), $u
        if ($h.location -and $h.code -in 301, 302) { $line += "  ->  REDIRECTS TO: $($h.location)" }
        $lines.Add($line); [void]$found.Add(@{ url = $u; code = $h.code; body = $h.body; location = $h.location })
    }
    if (-not $real) {
        $wl = 'built-in'; if ($Wordlist) { $wl = $Wordlist }
        $out = $(if ($lines.Count) { $lines -join "`n" } else { 'Task Completed - no paths found' })
        [void](Add-PvStep $r "Invoke-PvDirsearch -Url $base -Wordlist $wl ($($words.Count) paths) -Status 200,301,302,401,403" $out $started)
    }
    Add-PvTested $r 'dir_sensitive' '^\[[\d:]+\] (200|301|302) '
    $ok = @($found | Where-Object { $_.code -in 200, 301, 302 })
    $sens = @($ok | Where-Object { $_.code -eq 200 -and $_.url -match $Script:SensitiveRx } | ForEach-Object { $_.url })
    if ($sens.Count) { Add-PvIssue $r 'dir_sensitive' @($sens | Select-Object -First 30 | ForEach-Object { [regex]::Escape($_) }) (($sens | Select-Object -First 30) -join ', ') }
    if ($ok.Count) { Add-PvIssue $r 'dir_found' @('^\[[\d:]+\] (200|301|302) ') ("$($ok.Count) paths: " + (($ok | Select-Object -First 40 | ForEach-Object { $_.url }) -join ', ')) }
    # directory listing on every discovered folder
    $dirs = @()
    foreach ($f in $ok) {
        if ($f.code -eq 200 -and $f.url.EndsWith('/')) { $dirs += $f.url }
        elseif ($f.code -in 301, 302 -and $f.url -notmatch '\.[a-z0-9]{1,5}$') { $dirs += ($f.url.TrimEnd('/') + '/') }
    }
    $dirs = @($dirs | Select-Object -Unique | Select-Object -First 15)
    $listed = 0
    foreach ($d in $dirs) {
        $h = Get-PvHttpQuick $d
        if (-not $h) { continue }
        $hits = @($h.body -split "`n" | Where-Object { $_ -match '(<title>Index of|Directory Listing For|Parent Directory)' } | ForEach-Object { $_.Trim() } | Select-Object -First 6)
        if ($hits.Count) {
            $listed++
            [void](Add-PvStep $r "$($Script:CurlName) -sk -m 15 '$d' | Select-String -Pattern 'Index of','Directory Listing For','Parent Directory'" ($hits -join "`n"))
            Add-PvIssue $r 'http_dirlisting' @($Script:ListingRx) $d
        }
    }
    if ($dirs.Count -and -not $listed) { Add-PvTested $r 'http_dirlisting' }
    return $r
}

# ------------------------------------------------------------------------------------------------ evidence view (shared by PNG + HTML)
$Script:OutMax = 40
$Script:Cols = 120

function Get-PvShownSteps($R, [string]$OnlyKey, $SafeTest) {
    $idx = @(0..([math]::Max(0, $R.steps.Count - 1))); if (-not $R.steps.Count) { return @() }
    if ($SafeTest) { if ($SafeTest.step -ge 0 -and $SafeTest.step -lt $R.steps.Count) { return @([int]$SafeTest.step) }; return $idx }
    if ($OnlyKey) {
        $used = @($R.marks | Where-Object { $_[2] -eq $OnlyKey } | ForEach-Object { [int]$_[0] } | Sort-Object -Unique)
        if ($used.Count -and $used -notcontains -1) { return $used }
    }
    return $idx
}

function Get-PvMarks($R, [int]$Step, [string]$Kind, [string]$OnlyKey) {
    return @($R.marks | Where-Object { $_[3] -eq $Kind -and ([int]$_[0] -eq -1 -or [int]$_[0] -eq $Step) -and (-not $OnlyKey -or $_[2] -eq $OnlyKey) } | ForEach-Object { $_[1] })
}

function Get-PvView($R, [string]$OnlyKey, $SafeTest) {
    # returns list of @{ text; kind('prompt'|'out'); hl('red'|'yellow'|'green'|'') ; cmd }
    $rows = New-Object Collections.ArrayList
    foreach ($si in (Get-PvShownSteps $R $OnlyKey $SafeTest)) {
        $st = $R.steps[$si]
        if ($SafeTest) { $reds = @($SafeTest.safe); $yels = @(); $hlName = 'green' }
        else { $reds = Get-PvMarks $R $si 'red' $OnlyKey; $yels = Get-PvMarks $R $si 'yellow' $OnlyKey; $hlName = 'red' }
        $lines = @($st.output -split "`n")
        $cmd = $st.cmd
        if ($lines.Count -gt $Script:OutMax) {
            $hits = @(); for ($i = 0; $i -lt $lines.Count; $i++) { foreach ($m in ($reds + $yels)) { if ($lines[$i].Trim() -and (Test-Rx $lines[$i] $m)) { $hits += $i; break } } }
            if ($hits.Count) {
                $tokens = @()
                foreach ($i in $hits) {
                    if ($tokens | Where-Object { $lines[$i].ToLower().Contains($_.ToLower()) }) { continue }
                    $words = @([regex]::Matches($lines[$i], '[A-Za-z0-9][\w.@/+-]*[A-Za-z0-9]') | ForEach-Object { $_.Value } | Where-Object { $_.Length -ge 3 })
                    if ($words.Count) { $tokens += ($words | Sort-Object Length -Descending | Select-Object -First 1) }
                    if ($tokens.Count -ge 6) { break }
                }
                $keep = @(); for ($i = 0; $i -lt $lines.Count; $i++) { if (($hits -contains $i) -or ($tokens | Where-Object { $lines[$i].ToLower().Contains($_.ToLower()) })) { $keep += $i } }
                $keep = @($keep | Select-Object -First $Script:OutMax)
                $lines = @($keep | ForEach-Object { $lines[$_] })
                if ($Style -eq 'kali') { $cmd += " | grep -iE '" + ($tokens -join '|') + "'" }
                else { $cmd += " | Select-String -Pattern " + (($tokens | ForEach-Object { "'" + $_ + "'" }) -join ',') }
            } else {
                $lines = @($lines[0..($Script:OutMax - 1)])
                if ($Style -eq 'kali') { $cmd += " | head -n $($Script:OutMax)" } else { $cmd += " | Select-Object -First $($Script:OutMax)" }
            }
        }
        if ($Style -eq 'kali') {
            [void]$rows.Add(@{ text = $Script:KaliLine1; kind = 'k1'; hl = '' })
            [void]$rows.Add(@{ text = "$($Script:KaliLine2)$cmd"; kind = 'k2'; hl = '' })
        } else { [void]$rows.Add(@{ text = "$($Script:PromptText)$cmd"; kind = 'prompt'; hl = '' }) }
        foreach ($ln in $lines) {
            $hl = ''
            if ($ln.Trim()) {
                foreach ($m in $reds) { if (Test-Rx $ln $m) { $hl = $hlName; break } }
                if (-not $hl) { foreach ($m in $yels) { if (Test-Rx $ln $m) { $hl = 'yellow'; break } } }
            }
            [void]$rows.Add(@{ text = $ln; kind = 'out'; hl = $hl })
        }
    }
    if ($Style -eq 'kali') {
        [void]$rows.Add(@{ text = $Script:KaliLine1; kind = 'k1'; hl = '' })
        [void]$rows.Add(@{ text = $Script:KaliLine2; kind = 'k2'; hl = ''; cursor = $true })
    } else { [void]$rows.Add(@{ text = $Script:PromptText; kind = 'prompt'; hl = ''; cursor = $true }) }
    return ,$rows
}

function Get-PvShotTime($R, [string]$OnlyKey, $SafeTest) {
    $t = $null
    foreach ($i in (Get-PvShownSteps $R $OnlyKey $SafeTest)) { try { $d = [datetimeoffset]::Parse($R.steps[$i].ts); if (-not $t -or $d -gt $t) { $t = $d } } catch { } }
    if (-not $t) { $t = [datetimeoffset]::Now }
    return $t.LocalDateTime
}

# ------------------------------------------------------------------------------------------------ PNG (Windows PowerShell console look)
function Draw-PvCells($G, [string]$Text, $Font, $Brush, [float]$X, [float]$Y, [float]$Cw, [int]$StartCol, $Fmt) {
    # draws char-by-char on a fixed grid; wide glyphs (㉿) take two cells and use a fallback font
    $col = $StartCol
    foreach ($ch in $Text.ToCharArray()) {
        if ([int]$ch -eq 0x327F) { $G.DrawString([string]$ch, $Script:WideFont, $Brush, $X + $col * $Cw - 1, $Y + 1, $Fmt); $col += 2; continue }
        if ($ch -ne ' ') { $G.DrawString([string]$ch, $Font, $Brush, $X + $col * $Cw, $Y, $Fmt) }
        $col++
    }
    return $col
}

function Save-PvPng($R, [string]$Path, [string]$OnlyKey = '', $SafeTest = $null) {
    if (-not $Script:CanDraw) { return '' }
    $rows = Get-PvView $R $OnlyKey $SafeTest
    $wrapped = New-Object Collections.ArrayList
    foreach ($row in $rows) {
        $t = [string]$row.text; if ($t.Length -eq 0) { [void]$wrapped.Add(@{ text = ''; kind = $row.kind; hl = $row.hl; first = $true; cursor = $row.cursor }); continue }
        for ($i = 0; $i -lt $t.Length; $i += $Script:Cols) {
            $piece = $t.Substring($i, [math]::Min($Script:Cols, $t.Length - $i))
            [void]$wrapped.Add(@{ text = $piece; kind = $row.kind; hl = $row.hl; first = ($i -eq 0); cursor = ($row.cursor -and ($i + $Script:Cols -ge $t.Length)) })
        }
    }
    $kali = ($Style -eq 'kali')
    $font = New-Object Drawing.Font($Script:FontName, 15, [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
    $bold = New-Object Drawing.Font($Script:FontName, 15, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)
    $ui = New-Object Drawing.Font('Segoe UI', 12, [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
    $uib = New-Object Drawing.Font('Segoe UI', 12, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)
    $tmp = New-Object Drawing.Bitmap(10, 10); $g0 = [Drawing.Graphics]::FromImage($tmp)
    $fmt = [Drawing.StringFormat]::GenericTypographic; $fmt.FormatFlags = $fmt.FormatFlags -bor [Drawing.StringFormatFlags]::MeasureTrailingSpaces
    $cw = $g0.MeasureString(('M' * 100), $font, 100000, $fmt).Width / 100; $g0.Dispose(); $tmp.Dispose()
    $lh = 19; $padX = 12; $padY = 10
    if ($kali) { $topBar = 26; $titleH = 30; $menuH = 24; $bottom = 0 } else { $topBar = 0; $titleH = 30; $menuH = 0; $bottom = 30 }
    $W = [int]($padX * 2 + $Script:Cols * $cw); $H = $topBar + $titleH + $menuH + $padY * 2 + $lh * $wrapped.Count + $bottom
    $bmp = New-Object Drawing.Bitmap($W, $H)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.TextRenderingHint = [Drawing.Text.TextRenderingHint]::ClearTypeGridFit
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $B = { param($r, $gg, $b) New-Object Drawing.SolidBrush([Drawing.Color]::FromArgb($r, $gg, $b)) }
    $clock = (Get-PvShotTime $R $OnlyKey $SafeTest).ToString($ClockFormat)
    if ($kali) {
        $bg = [Drawing.Color]::FromArgb(35, 37, 46); $fgb = & $B 230 230 230
        $g.Clear($bg)
        $g.FillRectangle((& $B 24 25 32), 0, 0, $W, $topBar)
        $sz = $g.MeasureString($clock, $uib); $g.DrawString($clock, $uib, (& $B 225 228 235), $W - $sz.Width - 14, 5)
        $g.FillRectangle((& $B 44 46 56), 0, $topBar, $W, $titleH)
        $title = "$($Script:KaliUser)@$($Script:KaliHost): ~"; $sz = $g.MeasureString($title, $uib)
        $g.DrawString($title, $uib, (& $B 220 220 225), ($W - $sz.Width) / 2, $topBar + 7)
        $pen = New-Object Drawing.Pen([Drawing.Color]::FromArgb(210, 210, 215), 2)
        $x = $W - 22; $g.DrawLine($pen, $x - 5, $topBar + 10, $x + 5, $topBar + 20); $g.DrawLine($pen, $x - 5, $topBar + 20, $x + 5, $topBar + 10)
        $x -= 30; $g.DrawRectangle($pen, $x - 5, $topBar + 10, 10, 10); $x -= 30; $g.DrawLine($pen, $x - 5, $topBar + 19, $x + 5, $topBar + 19)
        $g.DrawRectangle($pen, 10, $topBar + 8, 16, 14)
        $g.FillRectangle((& $B 40 42 52), 0, $topBar + $titleH, $W, $menuH)
        $mx = 12; foreach ($it in @('File', 'Actions', 'Edit', 'View', 'Help')) { $g.DrawString($it, $ui, (& $B 200 200 205), $mx, $topBar + $titleH + 4); $mx += $g.MeasureString($it, $ui).Width + 18 }
    } else {
        $bg = [Drawing.Color]::FromArgb(12, 12, 12); $fgb = & $B 204 204 204
        $g.Clear($bg)
        $g.FillRectangle([Drawing.Brushes]::White, 0, 0, $W, $titleH)
        $g.FillRectangle((& $B 1 36 86), 9, 8, 16, 14)
        $g.DrawString('>_', (New-Object Drawing.Font('Consolas', 9, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)), [Drawing.Brushes]::White, 10, 9)
        $g.DrawString($Script:WindowTitle, $ui, [Drawing.Brushes]::Black, 32, 7)
        $pen = New-Object Drawing.Pen([Drawing.Color]::FromArgb(40, 40, 40), 1)
        $x = $W - 30; $g.DrawLine($pen, $x - 5, 10, $x + 5, 20); $g.DrawLine($pen, $x - 5, 20, $x + 5, 10)
        $x -= 46; $g.DrawRectangle($pen, $x - 5, 10, 10, 10); $x -= 46; $g.DrawLine($pen, $x - 5, 15, $x + 5, 15)
    }
    $top = $topBar + $titleH + $menuH + $padY
    $boxCol = @{ red = [Drawing.Color]::FromArgb(255, 40, 40); yellow = [Drawing.Color]::FromArgb(255, 196, 0); green = [Drawing.Color]::FromArgb(40, 205, 95) }
    $i = 0
    while ($i -lt $wrapped.Count) {
        $k = $wrapped[$i].hl
        if ($k) {
            $j = $i; while ($j + 1 -lt $wrapped.Count -and $wrapped[$j + 1].hl -eq $k) { $j++ }
            $maxc = 0; for ($q = $i; $q -le $j; $q++) { $maxc = [math]::Max($maxc, ([string]$wrapped[$q].text).TrimEnd().Length) }
            $g.DrawRectangle((New-Object Drawing.Pen($boxCol[$k], 3)), [int]($padX - 4), [int]($top + $i * $lh - 1), [int]([math]::Min($Script:Cols, $maxc) * $cw + 8), [int](($j - $i + 1) * $lh + 2))
            $i = $j + 1
        } else { $i++ }
    }
    $yellow = & $B 249 241 165; $gray = & $B 150 150 150; $cyan = & $B 58 150 221
    $kGreen = & $B 62 207 142; $kBlue = & $B 64 141 255; $kRed = & $B 255 75 75
    for ($n = 0; $n -lt $wrapped.Count; $n++) {
        $row = $wrapped[$n]; $y = $top + $n * $lh; $t = [string]$row.text; $endCol = $t.Length
        if ($row.kind -eq 'k1' -and $row.first) {
            $lc = $kGreen; $uc = $kBlue; if ($Script:KaliRoot) { $lc = $kBlue; $uc = $kRed }
            $c = Draw-PvCells $g '┌──(' $font $lc $padX $y $cw 0 $fmt
            $c = Draw-PvCells $g "$($Script:KaliUser)㉿$($Script:KaliHost)" $bold $uc $padX $y $cw $c $fmt
            $c = Draw-PvCells $g ')-[' $font $lc $padX $y $cw $c $fmt
            $c = Draw-PvCells $g '~' $bold $fgb $padX $y $cw $c $fmt
            $endCol = Draw-PvCells $g ']' $font $lc $padX $y $cw $c $fmt
        } elseif ($row.kind -eq 'k2' -and $row.first) {
            $lc = $kGreen; $uc = $kBlue; $sym = '$'; if ($Script:KaliRoot) { $lc = $kBlue; $uc = $kRed; $sym = '#' }
            $c = Draw-PvCells $g '└─' $font $lc $padX $y $cw 0 $fmt
            $c = Draw-PvCells $g $sym $bold $uc $padX $y $cw $c $fmt
            $rest = ''; if ($t.Length -gt $Script:KaliLine2.Length) { $rest = $t.Substring($Script:KaliLine2.Length) }
            $endCol = Draw-PvCells $g (' ' + $rest) $font $fgb $padX $y $cw $c $fmt
        } elseif ($row.kind -eq 'prompt' -and $row.first) {
            $pl = $Script:PromptText.Length
            $g.DrawString($t.Substring(0, [math]::Min($pl, $t.Length)), $font, $fgb, $padX, $y, $fmt)
            $rest = ''; if ($t.Length -gt $pl) { $rest = $t.Substring($pl) }
            $col = $pl; $expectCmd = $true
            foreach ($tok in [regex]::Matches($rest, "'[^']*'|\S+|\s+")) {
                $v = $tok.Value; $b = $fgb
                if ($v -match '^\s+$') { } elseif ($v -eq '|' -or $v -eq ';') { $expectCmd = $true } elseif ($expectCmd) { $b = $yellow; $expectCmd = $false }
                elseif ($v.StartsWith('-')) { $b = $gray } elseif ($v.StartsWith("'")) { $b = $cyan }
                $g.DrawString($v, $font, $b, $padX + $col * $cw, $y, $fmt); $col += $v.Length
            }
        } else { $g.DrawString($t, $font, $fgb, $padX, $y, $fmt) }
        if ($row.cursor) {
            if ($kali) { $g.FillRectangle($fgb, [float]($padX + ($endCol + 0) * $cw), [float]($y + 2), [float]$cw, [float]($lh - 5)) }
            else { $g.FillRectangle($fgb, [float]($padX + $t.Length * $cw), [float]($y + $lh - 4), [float]$cw, [float]2) }
        }
    }
    if (-not $kali) {
        $tb = $H - $bottom
        $g.FillRectangle((& $B 32 32 32), 0, $tb, $W, $bottom)
        $sz = $g.MeasureString($clock, $ui); $g.DrawString($clock, $ui, [Drawing.Brushes]::White, $W - $sz.Width - 14, $tb + 7)
    }
    $g.Dispose()
    $dir = Split-Path $Path -Parent; if (-not (Test-Path $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $bmp.Save($Path, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    return $Path
}

function Write-PvEvidence($R) {
    if ($R.status -eq 'N/A' -or -not $R.steps.Count) { return }
    $label = Get-PvSafeName ((Get-PvLabel $R) -replace ':', '_')
    $base = Join-Path (Join-Path $Script:Out "checks\$($R.check)") $label
    $dir = Split-Path $base -Parent; if (-not (Test-Path $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force) }
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("# PieVa evidence | check=$($R.check) target=$(Get-PvLabel $R) status=$($R.status)")
    foreach ($i in $R.issues) { $d = ''; if ($R.details.ContainsKey($i.key)) { $d = ' :: ' + ($R.details[$i.key] -join '; ') }; [void]$sb.AppendLine("# [$($i.severity)] $($i.title)$d") }
    foreach ($n in $R.notes) { [void]$sb.AppendLine("# note: $n") }
    if ($R.error) { [void]$sb.AppendLine("# error: $($R.error)") }
    [void]$sb.AppendLine()
    foreach ($st in $R.steps) { [void]$sb.AppendLine("# executed: $($st.started)  finished: $($st.ts)"); [void]$sb.AppendLine("$($Script:PromptText)$($st.cmd)"); [void]$sb.AppendLine($st.output); [void]$sb.AppendLine() }
    [IO.File]::WriteAllText("$base.txt", $sb.ToString(), [Text.Encoding]::UTF8)
    $R.evidence_txt = "$base.txt"
    if ($NoPng -or $R.status -eq 'ERROR') { return }
    try {
        $R.evidence_png = Save-PvPng $R "$base.png"
        foreach ($iss in $R.issues) {
            $p = Join-Path (Join-Path $Script:Out ('findings\' + (Get-PvSafeName "$($iss.severity)_$($iss.title)" 100))) "$label`_$($R.check).png"
            $R.issue_pngs[$iss.key] = Save-PvPng $R $p $iss.key
        }
        if (-not $NoSafePng) {
            foreach ($t in $R.tests) {
                if (@($R.issues | Where-Object { $_.key -eq $t.issue.key }).Count) { continue }
                $p = Join-Path (Join-Path $Script:Out ('not_vulnerable\' + (Get-PvSafeName $t.issue.title 100))) "$label`_$($R.check).png"
                $R.safe_pngs[$t.issue.key] = Save-PvPng $R $p '' $t
            }
        }
    } catch { [void]$R.notes.Add("PNG render failed: $($_.Exception.Message)") }
}

# ------------------------------------------------------------------------------------------------ HTML report
function ConvertTo-PvHtml([string]$s) { return [Net.WebUtility]::HtmlEncode($s) }

function Get-PvHtmlConsole($R, [string]$OnlyKey, $SafeTest) {
    $rows = Get-PvView $R $OnlyKey $SafeTest
    $sb = New-Object Text.StringBuilder
    $clock = (Get-PvShotTime $R $OnlyKey $SafeTest).ToString($ClockFormat)
    if ($Style -eq 'kali') {
        [void]$sb.Append("<div class='win kali'><div class='kclock'>$clock</div><div class='ktb'>$(ConvertTo-PvHtml "$($Script:KaliUser)@$($Script:KaliHost): ~")<span class='kbtn'>&#x2014; &#x2610; &#x2715;</span></div><div class='kmenu'>File&nbsp;&nbsp;&nbsp; Actions&nbsp;&nbsp;&nbsp; Edit&nbsp;&nbsp;&nbsp; View&nbsp;&nbsp;&nbsp; Help</div><pre class='kcon'>")
    } else {
        [void]$sb.Append("<div class='win'><div class='tb'><span class='ic'>&gt;_</span>$(ConvertTo-PvHtml $Script:WindowTitle)<span class='btn'>&#x2014; &#x2610; &#x2715;</span></div><pre class='con'>")
    }
    $lc = 'kg'; $uc = 'kb'; $sym = '$'; if ($Script:KaliRoot) { $lc = 'kb'; $uc = 'kr'; $sym = '#' }
    foreach ($row in $rows) {
        $cls = ''; if ($row.hl) { $cls = " class='hl-$($row.hl)'" }
        $cur = ''; if ($row.cursor) { if ($Style -eq 'kali') { $cur = "<span class='kcur'>&#x2588;</span>" } else { $cur = "<span class='cur'>_</span>" } }
        if ($row.kind -eq 'k1') { $t = "<span class='$lc'>&#x250C;&#x2500;&#x2500;(</span><b class='$uc'>$(ConvertTo-PvHtml $Script:KaliUser)&#x327F;$(ConvertTo-PvHtml $Script:KaliHost)</b><span class='$lc'>)-[</span><b>~</b><span class='$lc'>]</span>" }
        elseif ($row.kind -eq 'k2') { $t = "<span class='$lc'>&#x2514;&#x2500;</span><b class='$uc'>$sym</b> " + (ConvertTo-PvHtml ([string]$row.text).Substring([math]::Min($Script:KaliLine2.Length, ([string]$row.text).Length))) }
        else { $t = ConvertTo-PvHtml ([string]$row.text) }
        [void]$sb.Append("<span$cls>$t$cur</span>`n")
    }
    if ($Style -eq 'kali') { [void]$sb.Append('</pre></div>') } else { [void]$sb.Append("</pre><div class='clock'>$clock</div></div>") }
    return $sb.ToString()
}

function Write-PvHtml([string]$Path) {
    $sev = @('Critical', 'High', 'Medium', 'Low', 'Info')
    $agg = [ordered]@{}
    foreach ($r in $Script:Results) { foreach ($i in $r.issues) {
        if (-not $agg.Contains($i.title)) { $agg[$i.title] = @{ issue = $i; items = New-Object Collections.ArrayList } }
        [void]$agg[$i.title].items.Add($r) } }
    $order = @($agg.Values | Sort-Object { [int]$_.issue.manual }, { [array]::IndexOf($sev, $_.issue.severity) }, { - $_.issue.cvss })
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append(@"
<!DOCTYPE html><html><head><meta charset='utf-8'><title>PieVa VA Report</title><style>
body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1f2a44;background:#f4f6fa}h1{margin:0}h2{border-bottom:2px solid #1f2a44;padding-bottom:4px}
table{border-collapse:collapse;margin:8px 0 18px}td,th{border:1px solid #c9ced8;padding:5px 9px;font-size:13px;vertical-align:top}th{background:#1f2a44;color:#fff}
.Critical{background:#7b0000;color:#fff}.High{background:#d32f2f;color:#fff}.Medium{background:#f57c00;color:#fff}.Low{background:#fbc02d}.Info{background:#1976d2;color:#fff}
.sev{font-weight:bold;text-align:center}.card{background:#fff;border:1px solid #d6dbe4;border-radius:6px;padding:12px 16px;margin:14px 0}
.win{border:1px solid #888;margin:10px 0;max-width:1180px;box-shadow:0 1px 4px rgba(0,0,0,.25)}.tb{background:#fff;color:#000;font:12px Segoe UI;padding:6px 10px;position:relative}
.ic{background:#012456;color:#fff;font:bold 9px Consolas;padding:1px 3px;margin-right:8px}.btn{position:absolute;right:12px;letter-spacing:22px;color:#333}
.con{background:#0c0c0c;color:#cccccc;font:14px Consolas,'Courier New',monospace;margin:0;padding:8px 10px;white-space:pre-wrap;word-break:break-all}
.con span{display:inline-block;min-width:1px}.hl-red{outline:3px solid #ff2828;outline-offset:1px}.hl-green{outline:3px solid #28cd5f;outline-offset:1px}.hl-yellow{outline:3px solid #ffc400;outline-offset:1px}
.cur{text-decoration:none}.clock{background:#202020;color:#fff;text-align:right;font:12px Segoe UI;padding:7px 14px}.nv{background:#d4edda}
.kali{background:#23252e}.kclock{background:#181920;color:#e1e4eb;text-align:right;font:bold 12px Segoe UI;padding:5px 14px}.ktb{background:#2c2e38;color:#dcdce1;text-align:center;font:bold 12px Segoe UI;padding:7px;position:relative}
.kbtn{position:absolute;right:12px;letter-spacing:14px}.kmenu{background:#282a34;color:#c8c8cd;font:12px Segoe UI;padding:4px 12px}
.kcon{background:#23252e;color:#e6e6e6;font:14px 'Fira Code',Consolas,monospace;margin:0;padding:8px 12px;white-space:pre-wrap;word-break:break-all}
.kg{color:#3ecf8e}.kb{color:#408dff}.kr{color:#ff4b4b}.kcur{color:#e6e6e6}
</style></head><body>
"@)
    $m = $Script:Meta
    [void]$sb.Append("<h1>$(ConvertTo-PvHtml $m.title)</h1><p>Engagement <b>$(ConvertTo-PvHtml $m.engagement)</b> &middot; Scan $(ConvertTo-PvHtml $m.started) &rarr; $(ConvertTo-PvHtml $m.finished) &middot; Scanner $(ConvertTo-PvHtml $m.scanner) ($(ConvertTo-PvHtml $m.source_ips)) &middot; Mode $(ConvertTo-PvHtml $m.mode) &middot; Active hosts $($m.hosts_active) / not active $($m.hosts_inactive)</p>")
    [void]$sb.Append('<h2>Summary</h2><table><tr><th>Severity</th><th>Findings</th><th>Instances</th></tr>')
    foreach ($s in $sev) { $f = @($order | Where-Object { $_.issue.severity -eq $s -and -not $_.issue.manual }); $n = ($f | ForEach-Object { $_.items.Count } | Measure-Object -Sum).Sum
        [void]$sb.Append("<tr><td class='sev $s'>$s</td><td>$($f.Count)</td><td>$([int]$n)</td></tr>") }
    [void]$sb.Append('</table>')
    [void]$sb.Append('<h2>Findings</h2>')
    $no = 0
    foreach ($a in $order) {
        $no++; $i = $a.issue
        $hosts = ($a.items | ForEach-Object { Get-PvLabel $_ } | Sort-Object -Unique) -join ', '
        $st = 'Confirmed'; if ($i.manual) { $st = 'Manual verification' }
        [void]$sb.Append("<div class='card'><h3>$no. $(ConvertTo-PvHtml $i.title) <span class='sev $($i.severity)' style='padding:2px 8px'>$($i.severity) $($i.cvss)</span> <small>$st</small></h3>")
        [void]$sb.Append("<p><b>Affected:</b> $(ConvertTo-PvHtml $hosts)</p><p>$(ConvertTo-PvHtml $i.description)</p><p><b>Remediation:</b> $(ConvertTo-PvHtml $i.remediation)</p>")
        foreach ($r in ($a.items | Select-Object -First 3)) { [void]$sb.Append("<p><b>PoC - $(ConvertTo-PvHtml (Get-PvLabel $r))</b></p>" + (Get-PvHtmlConsole $r $i.key $null)) }
        [void]$sb.Append('</div>')
    }
    [void]$sb.Append('<h2>Not vulnerable (PoC)</h2>')
    foreach ($r in $Script:Results) { foreach ($t in $r.tests) {
        if ((Get-PvTestStatus $r $t.issue.key) -ne 'Not Vulnerable') { continue }
        [void]$sb.Append("<div class='card nv'><b>$(ConvertTo-PvHtml $t.issue.title)</b> - $(ConvertTo-PvHtml (Get-PvLabel $r)) : Not Vulnerable" + (Get-PvHtmlConsole $r '' $t) + '</div>') } }
    [void]$sb.Append('<h2>Open services</h2><table><tr><th>Host</th><th>Port</th><th>Service</th><th>TLS</th><th>Banner</th></tr>')
    foreach ($s in $Script:Services) { [void]$sb.Append("<tr><td>$($s.host)</td><td>$($s.port)/$($s.proto)</td><td>$($s.name)</td><td>$(if ($s.tunnel) { 'yes' })</td><td>$(ConvertTo-PvHtml $s.banner)</td></tr>") }
    [void]$sb.Append('</table><p><i>For authorised security testing only. Generated by PieVa for PowerShell ' + $PieVaVersion + ' by ' + $PieVaAuthor + '.</i></p></body></html>')
    [IO.File]::WriteAllText($Path, $sb.ToString(), [Text.Encoding]::UTF8)
}

# ------------------------------------------------------------------------------------------------ XLSX (OpenXML, no Office needed)
function ConvertTo-PvXml([string]$s) { if ($null -eq $s) { return '' }; return [Security.SecurityElement]::Escape(($s -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]', '')) }

function Get-PvSheetXml([object[]]$Rows, [int[]]$Widths, [int]$HeaderRow = 1) {
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">')
    if ($HeaderRow -gt 0) { [void]$sb.Append("<sheetViews><sheetView workbookViewId=""0""><pane ySplit=""$HeaderRow"" topLeftCell=""A$($HeaderRow + 1)"" activePane=""bottomLeft"" state=""frozen""/></sheetView></sheetViews>") }
    [void]$sb.Append('<cols>'); for ($c = 0; $c -lt $Widths.Count; $c++) { [void]$sb.Append("<col min=""$($c + 1)"" max=""$($c + 1)"" width=""$($Widths[$c])"" customWidth=""1""/>") }; [void]$sb.Append('</cols><sheetData>')
    $rn = 0
    foreach ($row in $Rows) {
        $rn++; [void]$sb.Append("<row r=""$rn"">")
        $cn = 0
        foreach ($cell in $row) {
            $cn++; $ref = ''; $q = $cn; while ($q -gt 0) { $m = ($q - 1) % 26; $ref = [char](65 + $m) + $ref; $q = [math]::Floor(($q - 1) / 26) }
            $style = 10; $val = $cell
            if ($cell -is [hashtable]) { $style = $cell.s; $val = $cell.v }
            if ($val -is [int] -or $val -is [double]) { [void]$sb.Append("<c r=""$ref$rn"" s=""$style""><v>$val</v></c>") }
            else { [void]$sb.Append("<c r=""$ref$rn"" s=""$style"" t=""inlineStr""><is><t xml:space=""preserve"">$(ConvertTo-PvXml ([string]$val))</t></is></c>") }
        }
        [void]$sb.Append('</row>')
    }
    [void]$sb.Append('</sheetData></worksheet>')
    return $sb.ToString()
}

function Write-PvXlsx([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $sevStyle = @{ Critical = 2; High = 3; Medium = 4; Low = 5; Info = 6 }
    $resStyle = @{ 'Vulnerable' = 7; 'Manual Verification' = 8; 'MANUAL_VERIFICATION' = 8; 'Not Vulnerable' = 9; 'SAFE' = 9 }
    $H = { param($t) @{ v = $t; s = 1 } }
    $sevs = @('Critical', 'High', 'Medium', 'Low', 'Info')
    $m = $Script:Meta
    # findings aggregation
    $agg = [ordered]@{}
    foreach ($r in $Script:Results) { foreach ($i in $r.issues) {
        if (-not $agg.Contains($i.title)) { $agg[$i.title] = @{ issue = $i; hosts = New-Object Collections.ArrayList; details = New-Object Collections.ArrayList; ev = '' } }
        $a = $agg[$i.title]; $lb = Get-PvLabel $r; if (-not $a.hosts.Contains($lb)) { [void]$a.hosts.Add($lb) }
        if ($r.details.ContainsKey($i.key)) { foreach ($d in $r.details[$i.key]) { [void]$a.details.Add("${lb}: $d") } }
        if (-not $a.ev -and $r.issue_pngs.ContainsKey($i.key)) { $a.ev = $r.issue_pngs[$i.key] } } }
    $order = @($agg.Values | Sort-Object { [int]$_.issue.manual }, { [array]::IndexOf($sevs, $_.issue.severity) }, { - $_.issue.cvss })
    $rel = { param($p) if ($p) { $p.Replace($Script:Out, '').TrimStart('\', '/') } else { '' } }
    # Summary
    $sum = @(, @(@{ v = $m.title; s = 11 }), , @(''))
    foreach ($kv in @(@('Client / Project', $m.project), @('Engagement ID', $m.engagement), @('Scan mode', $m.mode), @('Scan started', $m.started), @('Scan finished', $m.finished),
            @('Tool', "PieVa for PowerShell $PieVaVersion by $PieVaAuthor"), @('Scanner host', $m.scanner), @('Source IP(s)', $m.source_ips), @('HTTP User-Agent', $m.user_agent),
            @('Approved scan window', $(if ($m.window) { $m.window } else { 'not restricted' })), @('Targets', $m.targets),
            @('Active hosts (ping)', $(if ($null -ne $m.hosts_active) { [string]$m.hosts_active } else { 'not checked' })), @('Not active hosts', $(if ($null -ne $m.hosts_inactive) { [string]$m.hosts_inactive } else { 'not checked' })),
            @('Open services', [string]$Script:Services.Count))) { $sum += , @(@{ v = $kv[0]; s = 12 }, [string]$kv[1]) }
    $sum += , @(''); $sum += , @((& $H 'Severity'), (& $H 'Confirmed (unique)'), (& $H 'Manual verification'), (& $H 'Affected instances'))
    foreach ($s in $sevs) {
        $c = @($order | Where-Object { $_.issue.severity -eq $s -and -not $_.issue.manual }).Count
        $mv = @($order | Where-Object { $_.issue.severity -eq $s -and $_.issue.manual }).Count
        $n = (@($order | Where-Object { $_.issue.severity -eq $s }) | ForEach-Object { $_.hosts.Count } | Measure-Object -Sum).Sum
        $sum += , @(@{ v = $s; s = $sevStyle[$s] }, [int]$c, [int]$mv, [int]$n)
    }
    $tc = @(); foreach ($r in $Script:Results) { foreach ($t in $r.tests) { $tc += , @($r, $t) } }
    $sum += , @(''); $sum += , @((& $H 'Test cases'), (& $H 'Count'))
    foreach ($lbl in @('Vulnerable', 'Manual Verification', 'Not Vulnerable')) { $sum += , @(@{ v = $lbl; s = $resStyle[$lbl] }, [int](@($tc | Where-Object { (Get-PvTestStatus $_[0] $_[1].issue.key) -eq $lbl }).Count)) }
    # Findings
    $fr = @(, @((& $H 'S.No'), (& $H 'Vulnerability'), (& $H 'Severity'), (& $H 'CVSS v3.1'), (& $H 'Status'), (& $H 'Affected Host(s)'), (& $H 'Count'), (& $H 'Details'), (& $H 'Description'), (& $H 'Remediation'), (& $H 'Evidence')))
    $no = 0
    foreach ($a in $order) { $no++; $i = $a.issue; $stt = 'Confirmed'; if ($i.manual) { $stt = 'Manual Verification' }
        $fr += , @([int]$no, $i.title, @{ v = $i.severity; s = $sevStyle[$i.severity] }, [double]$i.cvss, @{ v = $stt; s = $resStyle[$(if ($i.manual) { 'Manual Verification' } else { 'Vulnerable' })] },
            ($a.hosts -join "`n"), [int]$a.hosts.Count, (($a.details | Select-Object -First 40) -join "`n"), $i.description, $i.remediation, (& $rel $a.ev)) }
    # Test cases
    $tr = @(, @((& $H 'S.No'), (& $H 'Host'), (& $H 'Hostname'), (& $H 'Port'), (& $H 'Check'), (& $H 'Test Case'), (& $H 'Severity (if vulnerable)'), (& $H 'Result'), (& $H 'Tested At'), (& $H 'PoC Evidence')))
    $no = 0
    foreach ($x in $tc) { $no++; $r = $x[0]; $t = $x[1]; $st = Get-PvTestStatus $r $t.issue.key
        $ev = $(if ($st -eq 'Not Vulnerable') { $r.safe_pngs[$t.issue.key] } else { $r.issue_pngs[$t.issue.key] }); if (-not $ev) { $ev = $r.evidence_png }
        $when = ''; if ($t.step -ge 0 -and $t.step -lt $r.steps.Count) { $when = ($r.steps[$t.step].ts -replace 'T', ' ').Substring(0, 19) }
        $tr += , @([int]$no, $r.host, $r.hostname, [int]$r.port, $r.check, $t.issue.title, @{ v = $t.issue.severity; s = $sevStyle[$t.issue.severity] }, @{ v = $st; s = $resStyle[$st] }, $when, (& $rel $ev)) }
    # Host results
    $hr = @(, @((& $H 'Host'), (& $H 'Hostname'), (& $H 'Port'), (& $H 'Proto'), (& $H 'Check'), (& $H 'Status'), (& $H 'Findings'), (& $H 'Notes / Errors'), (& $H 'Evidence')))
    foreach ($r in $Script:Results) { $hr += , @($r.host, $r.hostname, [int]$r.port, $r.proto, $r.check, @{ v = $r.status; s = $(if ($resStyle.ContainsKey($r.status)) { $resStyle[$r.status] } else { 10 }) },
            (($r.issues | ForEach-Object { "[$($_.severity)] $($_.title)" }) -join "`n"), ((@($r.notes) + @($r.error) | Where-Object { $_ }) -join "`n"), (& $rel $r.evidence_png)) }
    # Services
    $sr = @(, @((& $H 'Host'), (& $H 'Hostname'), (& $H 'Port'), (& $H 'Proto'), (& $H 'Service'), (& $H 'TLS'), (& $H 'Banner')))
    foreach ($s in $Script:Services) { $sr += , @($s.host, $s.hostname, [int]$s.port, $s.proto, $s.name, $(if ($s.tunnel) { 'yes' } else { '' }), $s.banner) }

    $sheets = [ordered]@{
        'Summary'      = Get-PvSheetXml $sum @(28, 60, 20, 20) 0
        'Findings'     = Get-PvSheetXml $fr @(6, 42, 11, 9, 14, 30, 7, 50, 60, 60, 34)
        'Test Cases'   = Get-PvSheetXml $tr @(6, 16, 22, 7, 12, 50, 13, 18, 20, 44)
        'Host Results' = Get-PvSheetXml $hr @(16, 22, 7, 6, 13, 22, 70, 40, 34)
        'Services'     = Get-PvSheetXml $sr @(16, 22, 7, 6, 16, 6, 60)
    }
    $styles = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="5"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FF000000"/><name val="Calibri"/></font><font><b/><sz val="18"/><color rgb="FF1F2A44"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="11"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FF1F2A44"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FF7B0000"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFD32F2F"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFF57C00"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFFBC02D"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1976D2"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFF8D7DA"/></patternFill></fill><fill><patternFill patternType="solid"><fgColor rgb="FFFFF3CD"/></patternFill></fill>
<fill><patternFill patternType="solid"><fgColor rgb="FFD4EDDA"/></patternFill></fill></fills>
<borders count="2"><border/><border><left style="thin"><color rgb="FFBFBFBF"/></left><right style="thin"><color rgb="FFBFBFBF"/></right><top style="thin"><color rgb="FFBFBFBF"/></top><bottom style="thin"><color rgb="FFBFBFBF"/></bottom></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="13">
<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
<xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf>
<xf numFmtId="0" fontId="1" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="4" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="5" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="2" fillId="6" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="1" fillId="7" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="center" vertical="top"/></xf>
<xf numFmtId="0" fontId="0" fillId="8" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="9" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="10" borderId="1" xfId="0" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>
<xf numFmtId="0" fontId="3" fillId="0" borderId="0" xfId="0" applyFont="1"/>
<xf numFmtId="0" fontId="4" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1"><alignment vertical="top"/></xf>
</cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>
'@
    if (Test-Path $Path) { Remove-Item $Path -Force }
    $fs = [IO.File]::Open($Path, 'CreateNew')
    $zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
    $add = { param($name, $content) $e = $zip.CreateEntry($name); $w = New-Object IO.StreamWriter($e.Open(), (New-Object Text.UTF8Encoding($false))); $w.Write($content); $w.Dispose() }
    $ct = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
    $wbs = ''; $rels = ''; $n = 0
    foreach ($k in $sheets.Keys) { $n++
        $ct += "<Override PartName=""/xl/worksheets/sheet$n.xml"" ContentType=""application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml""/>"
        $wbs += "<sheet name=""$k"" sheetId=""$n"" r:id=""rId$n""/>"
        $rels += "<Relationship Id=""rId$n"" Type=""http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"" Target=""worksheets/sheet$n.xml""/>"
        & $add "xl/worksheets/sheet$n.xml" $sheets[$k] }
    $ct += '</Types>'
    $rels += "<Relationship Id=""rId$($n + 1)"" Type=""http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles"" Target=""styles.xml""/>"
    & $add '[Content_Types].xml' $ct
    & $add '_rels/.rels' '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
    & $add 'xl/workbook.xml' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' + $wbs + '</sheets></workbook>')
    & $add 'xl/_rels/workbook.xml.rels' ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + $rels + '</Relationships>')
    & $add 'xl/styles.xml' $styles
    $zip.Dispose(); $fs.Dispose()
}

# ------------------------------------------------------------------------------------------------ CSV + JSON
function Write-PvCsvReports {
    $sum = Join-Path $Script:Out 'summary.csv'; $tcp = Join-Path $Script:Out 'test_cases.csv'
    if (Test-Path $sum) { Remove-Item $sum }; if (Test-Path $tcp) { Remove-Item $tcp }
    Write-PvCsvRow $sum @('host', 'hostname', 'port', 'proto', 'check', 'status', 'findings', 'notes', 'evidence')
    Write-PvCsvRow $tcp @('host', 'hostname', 'port', 'proto', 'check', 'test_case', 'severity_if_vulnerable', 'result', 'tested_at', 'evidence')
    foreach ($r in $Script:Results) {
        Write-PvCsvRow $sum @($r.host, $r.hostname, $r.port, $r.proto, $r.check, $r.status, (($r.issues | ForEach-Object { "[$($_.severity)] $($_.title)" }) -join ' | '), (@($r.notes) -join ' | '), $r.evidence_png)
        foreach ($t in $r.tests) {
            $st = Get-PvTestStatus $r $t.issue.key
            $ev = $(if ($st -eq 'Not Vulnerable') { $r.safe_pngs[$t.issue.key] } else { $r.issue_pngs[$t.issue.key] })
            $when = ''; if ($t.step -ge 0 -and $t.step -lt $r.steps.Count) { $when = ($r.steps[$t.step].ts -replace 'T', ' ').Substring(0, 19) }
            Write-PvCsvRow $tcp @($r.host, $r.hostname, $r.port, $r.proto, $r.check, $t.issue.title, $t.issue.severity, $st, $when, $ev)
        }
    }
}

function Write-PvJson {
    $svcs = @($Script:Services | ForEach-Object { [ordered]@{ host = $_.host; port = [int]$_.port; proto = $_.proto; name = $_.name; product = $_.product; version = $_.version; tunnel = $_.tunnel; hostname = $_.hostname } })
    $doc = [ordered]@{ meta = $Script:Meta; services = $svcs; results = @($Script:Results) }
    [IO.File]::WriteAllText((Join-Path $Script:Out 'results.json'), ($doc | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))
}

# ================================================================================================ runtime helpers
function Initialize-PvRuntime {
    $Script:NullDev = '/dev/null'; if ($Script:OnWindows) { $Script:NullDev = 'NUL' }
    $Script:Curl = $null; $Script:CurlName = 'curl'
    $cc = Get-Command curl.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $cc) { $cc = Get-Command curl -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 }
    if ($cc) { $Script:Curl = $cc.Source; $Script:CurlName = $(if ($Script:OnWindows) { 'curl.exe' } else { 'curl' }) }
    $ns = Get-Command nslookup -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    $Script:NsLookup = $null; if ($ns) { $Script:NsLookup = $ns.Source }
    $Script:UA = $(if ($Engagement) { "PieVa-VAPT/$Engagement" } else { "PieVa-VAPT/$PieVaVersion" })
    $Script:SocMode = -not $Fast
}

# ---- background worker mode (started by the main scan for long-running checks)
if ($InternalDirsearch) {
    Initialize-PvRuntime
    $Script:ActivityLog = $InternalLog; $Script:SourceIps = @{}
    $svc = ConvertTo-PvHashtable (Get-Content $InternalDirsearch -Raw | ConvertFrom-Json)
    $r = $null
    try { $r = Invoke-PvCheckDirsearch $svc } catch { $r = New-PvResult 'dirsearch' $svc; $r.error = $_.Exception.Message }
    Complete-PvResult $r
    [IO.File]::WriteAllText($InternalOut, ($r | ConvertTo-Json -Depth 12), (New-Object Text.UTF8Encoding($false)))
    return
}

# ================================================================================================ engine selection
if ($Mode -eq 'ask') {
    $interactive = [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected
    $Mode = 'powershell'
    if ($interactive) {
        Write-Host "`nSelect scanning engine" -ForegroundColor White
        Write-Host '  1) PowerShell - built-in PowerShell/.NET engine (no install, no admin), PowerShell terminal evidence'
        Write-Host '  2) Kali       - Kali tools (here on Kali, or Kali in WSL on Windows), Kali terminal evidence'
        $ans = Read-Host 'engine [1]'
        if ($ans -match '^(2|kali)$') { $Mode = 'kali' }
    }
}
if ($Mode -eq 'kali') {
    $map = @('--mode', 'kali')
    $toLinuxPath = { param($p) $p }
    $wslPrefix = @()
    $useWsl = $false
    if ($Script:OnWindows) {
        $distro = $null
        if (Get-Command wsl.exe -ErrorAction SilentlyContinue) { $distro = (& wsl.exe -l -q 2>$null) -replace "`0", '' | Where-Object { $_ -match 'kali' } | Select-Object -First 1 }
        if ($distro) {
            $useWsl = $true; $distro = $distro.Trim()
            $toLinuxPath = { param($p) (& wsl.exe -d $distro wslpath -a ($p -replace '\\', '/')).Trim() }
        } else {
            Write-Host '[!] Kali engine needs Kali Linux (WSL: wsl --install -d kali-linux, then ./install.sh inside Kali). Using the PowerShell engine instead.' -ForegroundColor Yellow
            $Mode = 'powershell'
        }
    } elseif (-not (Get-Command pieva -CommandType Application -ErrorAction SilentlyContinue)) {
        Write-Host "[!] Kali edition 'pieva' not installed here (run ./install.sh). Using the PowerShell engine instead." -ForegroundColor Yellow
        $Mode = 'powershell'
    }
    if ($Mode -eq 'kali') {
        foreach ($t in $Target) { $map += @('-t', $t) }
        if ($TargetFile) { $map += @('-T', (& $toLinuxPath ([IO.Path]::GetFullPath($TargetFile)))) }
        if ($Ports -in @('checks', 'full', 'top1000')) { $map += @('--profile', @{checks = 'checks'; full = 'full'; top1000 = 'standard' }[$Ports]) }
        elseif ($Ports -and $Ports -ne 'all') { $map += @('-p', $Ports) }
        if ($Checks -and $Checks -ne 'all') { $map += @('-m', $Checks) } else { $map += @('-m', 'all') }
        if ($Fast) { $map += '--fast' }
        foreach ($kv in @(@('--engagement', $Engagement), @('--project', $Project), @('--window', $Window), @('--prompt', $Prompt), @('--style', $Style))) { if ($kv[1]) { $map += @($kv[0], $kv[1]) } }
        $map += @('-o', (& $toLinuxPath ([IO.Path]::GetFullPath($OutDir))))
        $cf = $ClockFormat -creplace 'HH', '%H' -creplace 'mm', '%M' -creplace 'ss', '%S' -creplace 'yyyy', '%Y' -creplace 'MMM', '%b' -creplace 'ddd', '%a' -creplace 'dd', '%d'
        $map += @('--clock-format', $cf)
        if ($NoPng) { $map += '--no-png' }; if ($NoSafePng) { $map += '--no-safe-png' }; if ($NoUdp) { $map += '--no-udp' }
        if ($useWsl) {
            Write-Host "[*] Kali engine via WSL ($distro): sudo pieva $($map -join ' ')" -ForegroundColor Cyan
            & wsl.exe -d $distro -- sudo pieva @map
        } else {
            Write-Host "[*] Kali engine: pieva $($map -join ' ')" -ForegroundColor Cyan
            & pieva @map
        }
        return
    }
}
if (-not $Style) { $Style = 'powershell' }

# ================================================================================================ main
$Script:PingSkipped = @()
$Script:Interactive = [Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected
$raw = @()
if ($Target) { $raw += $Target }
if ($TargetFile) { $raw += (Get-Content $TargetFile | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') }) }
if (-not $raw.Count) { $raw = @(Read-Host 'Targets (IP / CIDR / range / host)') }
$targets = ConvertFrom-PvTargets $raw
if (-not $targets.Count) { Write-Host '[!] No valid targets.' -ForegroundColor Red; return }

Write-Host @'

   ____  _      __     __
  |  _ \(_) ___ \ \   / /_ _
  | |_) | |/ _ \ \ \ / / _` |
  |  __/| |  __/  \ V / (_| |
  |_|   |_|\___|   \_/ \__,_|
'@ -ForegroundColor Cyan
Write-Host "  PieVa for PowerShell v$PieVaVersion  by $PieVaAuthor  -  agentless network VA (no install, no admin)" -ForegroundColor Green
Write-Host "  For authorised security testing only.`n" -ForegroundColor Yellow

# ---- environment
$runId = Get-Date -Format 'run_yyyyMMdd_HHmmss'
$Script:Out = [IO.Path]::GetFullPath((Join-Path $OutDir $runId))
[void](New-Item -ItemType Directory -Path $Script:Out -Force)
Initialize-PvRuntime

# ---- prompt identity / terminal style
$user = $env:USERNAME; if (-not $user) { $user = $env:USER }; if (-not $user) { $user = 'tester' }
$comp = $env:COMPUTERNAME; if (-not $comp) { $comp = [Net.Dns]::GetHostName() }
$Script:KaliUser = 'kali'; $Script:KaliHost = 'kali'; $Script:KaliRoot = $false
if ($Prompt -match '^(.+)@(.+)$') { $Script:KaliUser = $Matches[1]; $Script:KaliHost = $Matches[2]; $user = $Matches[1]; $Script:KaliRoot = ($Matches[1] -eq 'root') }
$Script:KaliLine1 = "┌──($($Script:KaliUser)㉿$($Script:KaliHost))-[~]"
$Script:KaliLine2 = $(if ($Script:KaliRoot) { '└─# ' } else { '└─$ ' })
$Script:PromptText = "PS C:\Users\$user> "
$isAdmin = $false
if ($Script:OnWindows) { try { $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { } }
$Script:WindowTitle = $(if ($isAdmin) { 'Administrator: Windows PowerShell' } else { 'Windows PowerShell' })
$Script:CanDraw = $false
if (-not $NoPng -and $Script:OnWindows) {
    try {
        & {
            Add-Type -AssemblyName System.Drawing -ErrorAction Stop
            $tb = New-Object Drawing.Bitmap(2, 2); $tb.Dispose()
            $fam = @((New-Object Drawing.Text.InstalledFontCollection).Families | ForEach-Object { $_.Name })
            $Script:FontName = 'Consolas'
            if ($Style -eq 'kali') { foreach ($f in @('Fira Code', 'Cascadia Mono', 'DejaVu Sans Mono', 'Consolas')) { if ($fam -contains $f) { $Script:FontName = $f; break } } }
            elseif ($fam -notcontains 'Consolas') { foreach ($f in @('Cascadia Mono', 'Courier New')) { if ($fam -contains $f) { $Script:FontName = $f; break } } }
            $wide = 'Malgun Gothic'; if ($fam -notcontains $wide) { $wide = 'Segoe UI Symbol' }
            $Script:WideFont = New-Object Drawing.Font($wide, 13, [Drawing.FontStyle]::Bold, [Drawing.GraphicsUnit]::Pixel)
            $Script:CanDraw = $true
        }
    } catch { Write-Host "[!] PNG screenshots unavailable ($($_.Exception.Message)). The HTML report has the same PoC views." -ForegroundColor Yellow }
} elseif (-not $NoPng) {
    Write-Host "[i] Not on Windows: PNG screenshots are produced by 'pieva --rebuild <run folder>' (Kali edition). HTML PoC report is written here." -ForegroundColor Yellow
}

# ---- SOC-friendly defaults
$soc = -not $Fast
$batch = 1000; $connMs = 700; $pauseMs = 0; $probeDelay = 0
if ($soc) { $batch = 150; $connMs = 1000; $pauseMs = 500; $probeDelay = 1 }
$Script:WindowSpec = $null
if ($Window) {
    if ($Window -match '^(\d{1,2}):?(\d{2})?-(\d{1,2}):?(\d{2})?$') { $Script:WindowSpec = @(([int]$Matches[1] * 60 + [int]("0" + $Matches[2])), ([int]$Matches[3] * 60 + [int]("0" + $Matches[4]))) }
    else { Write-Host "[!] Invalid -Window '$Window' (use HH:MM-HH:MM)" -ForegroundColor Red; return }
}
$Script:SourceIps = @{}
foreach ($t in $targets) { $Script:SourceIps[$t.ip] = Get-PvSourceIp $t.ip; if ($t.hostname) { $Script:SourceIps[$t.hostname] = $Script:SourceIps[$t.ip] } }
$srcs = ($Script:SourceIps.Values | Sort-Object -Unique) -join ', '
$Script:ActivityLog = Join-Path $Script:Out 'scan_activity_log.csv'
Write-PvCsvRow $Script:ActivityLog @('started', 'finished', 'source_ip', 'target', 'port', 'proto', 'check', 'command', 'exit_code')
$Script:Meta = [ordered]@{
    title = "PieVa - Network Vulnerability Assessment Report$(if ($Project) { " - $Project" })"; project = $Project; engagement = $Engagement
    started = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); finished = ''; version = "$PieVaVersion (PowerShell)"; scanner = "$user@$comp"
    targets = ($raw -join ', '); source_ips = $srcs; user_agent = $Script:UA; window = $Window
    mode = $(if ($soc) { 'SOC-friendly (low impact)' } else { 'fast' }); platform = 'windows-powershell'; style = $Style; checks = @()
    hosts_active = $null; hosts_inactive = $null
}
$profileDesc = $(if ($soc) { "SOC-friendly: TCP connect scan, $batch parallel probes, ${pauseMs}ms pause between batches, 1 check at a time, ${probeDelay}s between checks" } else { 'fast' })
$notice = @(
    'VULNERABILITY ASSESSMENT - SOC NOTIFICATION', ('=' * 46),
    "Engagement ID      : $(if ($Engagement) { $Engagement } else { '-' })", "Client / project   : $(if ($Project) { $Project } else { '-' })",
    "Prepared           : $(Get-Date -Format 'yyyy-MM-dd HH:mm zzz')", "Scanner host       : $user@$comp (PieVa for PowerShell)",
    "Source IP(s)       : $srcs", "HTTP User-Agent    : $($Script:UA)", "Approved window    : $(if ($Window) { $Window } else { 'not restricted' })",
    "Scan profile       : $profileDesc", '', 'Targets in scope:') + ($raw | ForEach-Object { "  - $_" }) + @('',
    'Activity: TCP port discovery, service identification, TLS/SSH configuration review, unauthenticated service checks',
    '(SMB, RDP, LDAP, DNS, SNMP, FTP, SMTP, databases, web headers). No exploitation, no DoS tests, no data modification.',
    'Expected detections: port scan / network sweep, anonymous-login attempts, failed-auth events, web scanner User-Agent.',
    '', 'A per-command activity log (scan_activity_log.csv) with timestamps is kept for alert correlation.')
[IO.File]::WriteAllText((Join-Path $Script:Out 'SOC_notification.txt'), ($notice -join "`r`n"), [Text.Encoding]::UTF8)
Write-Host "[+] SOC notice: $(Join-Path $Script:Out 'SOC_notification.txt')  (share with the client SOC before scanning)" -ForegroundColor Green
Write-Host "    source IP(s): $srcs | User-Agent: $($Script:UA) | window: $(if ($Window) { $Window } else { 'any' }) | mode: $($Script:Meta.mode) | style: $Style"
Write-Host "[*] $($targets.Count) target(s) | output -> $($Script:Out)" -ForegroundColor Cyan

# ---- host discovery (ping): active / not active
$ips = @($targets | ForEach-Object { $_.ip } | Sort-Object -Unique)
if (-not $NoPing) {
    Write-Host "[*] Host discovery (ICMP echo + TCP ping on $($Script:PingTcpPorts -join ',')) on $($ips.Count) host(s)" -ForegroundColor Cyan
    [void](Write-PvLog (Get-PvNow) (Get-PvNow) 'discovery' 0 'icmp/tcp' 'ping' "Ping sweep (ICMP echo, TCP $($Script:PingTcpPorts -join ',')) of $($ips.Count) hosts")
    $alive = Invoke-PvPingSweep $ips
    $live = @($ips | Where-Object { $alive.ContainsKey($_) }); $dead = @($ips | Where-Object { -not $alive.ContainsKey($_) })
    $nameOf = { param($ip) $n = @($targets | Where-Object { $_.ip -eq $ip -and $_.hostname } | ForEach-Object { $_.hostname }); if ($n.Count) { "$ip  ($($n -join ', '))" } else { $ip } }
    [IO.File]::WriteAllText((Join-Path $Script:Out 'live_hosts.txt'), (($live | ForEach-Object { & $nameOf $_ }) -join "`r`n") + $(if ($live.Count) { "`r`n" }), [Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $Script:Out 'not_live_hosts.txt'), (($dead | ForEach-Object { & $nameOf $_ }) -join "`r`n") + $(if ($dead.Count) { "`r`n" }), [Text.Encoding]::ASCII)
    $hs = Join-Path $Script:Out 'host_status.csv'; Write-PvCsvRow $hs @('ip', 'status', 'reason')
    foreach ($ip in $live) { Write-PvCsvRow $hs @($ip, 'active', $alive[$ip]) }
    foreach ($ip in $dead) { Write-PvCsvRow $hs @($ip, 'not active', 'no ICMP reply, no TCP response') }
    $Script:Meta.hosts_active = $live.Count; $Script:Meta.hosts_inactive = $dead.Count
    Write-Host "    active: $($live.Count)   not active: $($dead.Count)   -> live_hosts.txt / not_live_hosts.txt" -ForegroundColor Green
    if ($PingOnly) { Write-Host "[+] Host lists in $($Script:Out)" -ForegroundColor Green; return }
    $ips = $live
    $targets = @($targets | Where-Object { $live -contains $_.ip })
    $Script:PingSkipped = @($dead)
    if (-not $ips.Count) {
        Write-Host "[!] No host answered ping (ICMP + TCP $($Script:PingTcpPorts -join ',')). Firewalls often block these probes." -ForegroundColor Yellow
        $go = $false
        if ($Script:Interactive) { $go = (Read-Host '    Port-scan all targets anyway (like nmap -Pn)? [Y/n]') -notmatch '^(n|no)$' }
        if (-not $go) { Write-Host '    Re-run with -NoPing to scan them anyway.'; return }
        $ips = $dead; $targets = @(ConvertFrom-PvTargets $raw); $Script:PingSkipped = @()
    }
}
# ---- port coverage
if (-not $PSBoundParameters.ContainsKey('Ports') -and $Script:Interactive) {
    Write-Host "`nPort coverage" -ForegroundColor White
    Write-Host '  1) Full scan    - all 65535 TCP ports (complete, slower on big scopes)'
    Write-Host "  2) Check ports  - only the $($Script:CheckPorts.Count) ports PieVa's checks test (fastest)"
    Write-Host '  3) Top ports    - 1-1024 + check ports'
    $ans = Read-Host 'coverage [1]'
    $Ports = @{ '2' = 'checks'; '3' = 'top1000' }[$ans]; if (-not $Ports) { $Ports = 'all' }
}
$Script:Meta.coverage = $Ports

# ---- discovery
$portList = ConvertFrom-PvPorts $Ports
foreach ($t in $targets) { foreach ($e in $t.extra) { if ($portList -notcontains $e) { $portList += $e } } }
if ($Script:WindowSpec) { Wait-PvWindow }
Write-Host "[*] Phase 1: TCP sweep of $($portList.Count) ports on $($ips.Count) host(s)" -ForegroundColor Cyan
[void](Write-PvLog (Get-PvNow) (Get-PvNow) 'discovery' 0 'tcp' 'discovery' "TCP connect sweep: $($portList.Count) ports x $($ips.Count) hosts (batch $batch, timeout ${connMs}ms)")
$open = Invoke-PvPortScan $ips $portList $batch $connMs $pauseMs
# firewall / SYN-proxy guard: a host 'open' on >1000 ports answers everything - keep only the check ports (no false positives)
$byHost = @{}; foreach ($o in $open) { $byHost[$o[0]] = 1 + [int]$byHost[$o[0]] }
foreach ($h in @($byHost.Keys)) {
    if ($byHost[$h] -gt 1000) {
        Write-Host "[!] $h answered on $($byHost[$h]) ports (firewall/SYN proxy) - keeping only check ports" -ForegroundColor Yellow
        $open = @($open | Where-Object { $_[0] -ne $h -or $Script:CheckPorts -contains $_[1] })
    }
}
if (-not @($open).Count) {
    Write-Host "`n[!] Discovery found 0 open ports - there is nothing for the checks to test." -ForegroundColor Yellow
    if ($Script:PingSkipped.Count -gt 0) { Write-Host "     - $($Script:PingSkipped.Count) host(s) did not answer ping and were NOT scanned (not_live_hosts.txt) -> re-run with -NoPing" }
    Write-Host '     - a firewall between this host and the targets drops the probes (try another segment / jump box)'
    Write-Host '     - wrong targets / VPN not connected (try: Test-NetConnection <ip> -Port 443)'
    Write-Host "[+] Host lists and logs in $($Script:Out)" -ForegroundColor Green
    return
}
Write-Host "[*] Phase 2: identifying $($open.Count) open port(s) (TLS / HTTP / banner)" -ForegroundColor Cyan
$Script:Services = New-Object Collections.ArrayList
foreach ($o in $open) {
    foreach ($t in @($targets | Where-Object { $_.ip -eq $o[0] })) {
        $svc = Get-PvServiceInfo $o[0] $o[1] $t.hostname
        [void]$Script:Services.Add($svc)
    }
}
$Script:Services | Sort-Object host, port | Format-Table @{ n = 'Host'; e = { $_.host } }, @{ n = 'Hostname'; e = { $_.hostname } }, @{ n = 'Port'; e = { "$($_.port)/tcp" } },
    @{ n = 'Service'; e = { $_.name } }, @{ n = 'TLS'; e = { if ($_.tunnel) { 'yes' } } }, @{ n = 'Banner'; e = { $b = [string]$_.banner; if ($b.Length -gt 60) { $b.Substring(0, 60) } else { $b } } } -AutoSize | Out-Host

# ---- plan + run checks
$wanted = @($Script:CheckList.Keys); if ($Checks -and $Checks -ne 'all') { $wanted = @($Checks -split ',' | ForEach-Object { $_.Trim().ToLower() }) }
$jobs = New-Object Collections.ArrayList
foreach ($s in $Script:Services) { foreach ($c in (Get-PvChecksFor $s)) { if ($wanted -contains $c) { [void]$jobs.Add(@($c, $s)) } } }
if (-not $NoUdp) {
    foreach ($t in $targets) {
        if ($wanted -contains 'dns') { [void]$jobs.Add(@('dns', [ordered]@{ host = $t.ip; port = 53; proto = 'udp'; name = 'domain'; product = ''; version = ''; tunnel = ''; hostname = $t.hostname; banner = '' })) }
        if ($wanted -contains 'snmp') { [void]$jobs.Add(@('snmp', [ordered]@{ host = $t.ip; port = 161; proto = 'udp'; name = 'snmp'; product = ''; version = ''; tunnel = ''; hostname = $t.hostname; banner = '' })) }
    }
}
$Script:Results = New-Object Collections.ArrayList
function Show-PvIssues($r) {
    foreach ($i in $r.issues) {
        $tag = 'VULN  '; $col = 'Red'; if ($i.manual) { $tag = 'MANUAL'; $col = 'Yellow' }
        Write-Host ("  {0} {1,-26} {2,-11} [{3}] {4}" -f $tag, (Get-PvLabel $r), $r.check, $i.severity, $i.title) -ForegroundColor $col
    }
    if ($r.status -eq 'ERROR') { Write-Host ("  ERR    {0,-26} {1,-11} {2}" -f (Get-PvLabel $r), $r.check, $r.error) -ForegroundColor Magenta }
}
# long-running checks (dirsearch) run in background PowerShell processes while the other checks continue
$bgQueue = New-Object Collections.Queue; $bgRunning = New-Object Collections.ArrayList
$bgDir = Join-Path $Script:Out '.background'; $bgMax = $(if ($soc) { 1 } else { 3 })
$fgJobs = @($jobs | Where-Object { $_[0] -ne 'dirsearch' })
foreach ($j in @($jobs | Where-Object { $_[0] -eq 'dirsearch' })) { $bgQueue.Enqueue($j) }
$psExe = (Get-Process -Id $PID).Path
function Start-PvBackground {
    while ($bgRunning.Count -lt $bgMax -and $bgQueue.Count) {
        $j = $bgQueue.Dequeue()
        if (-not (Test-Path $bgDir)) { [void](New-Item -ItemType Directory -Path $bgDir -Force) }
        $id = [guid]::NewGuid().ToString('N').Substring(0, 8)
        $in = Join-Path $bgDir "$id.svc.json"; $outF = Join-Path $bgDir "$id.result.json"
        [IO.File]::WriteAllText($in, ($j[1] | ConvertTo-Json -Depth 4))
        $a = "-NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Mode powershell -InternalDirsearch `"$in`" -InternalOut `"$outF`" -InternalLog `"$($Script:ActivityLog)`" -Timeout $Timeout"
        if ($Engagement) { $a += " -Engagement `"$Engagement`"" }; if ($Fast) { $a += ' -Fast' }; if ($Wordlist) { $a += " -Wordlist `"$([IO.Path]::GetFullPath($Wordlist))`"" }
        $psi = New-Object Diagnostics.ProcessStartInfo($psExe, $a); $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        [void]$bgRunning.Add(@{ proc = [Diagnostics.Process]::Start($psi); out = $outF; svc = $j[1] })
    }
}
function Receive-PvBackground {
    foreach ($b in @($bgRunning)) {
        if (-not $b.proc.HasExited) { continue }
        $bgRunning.Remove($b)
        $r = $null
        if (Test-Path $b.out) { try { $r = ConvertTo-PvHashtable (Get-Content $b.out -Raw | ConvertFrom-Json) } catch { } }
        if (-not $r) { $r = New-PvResult 'dirsearch' $b.svc; $r.error = 'background dirsearch failed' ; Complete-PvResult $r }
        [void]$Script:Results.Add($r); Show-PvIssues $r
    }
}
if ($bgQueue.Count) {
    Start-PvBackground
    Write-Host "[*] $($bgQueue.Count + $bgRunning.Count) dirsearch job(s) running in the background - other checks continue in parallel" -ForegroundColor Cyan
}
Write-Host "[*] Running $($fgJobs.Count) checks ($($Script:Meta.mode))" -ForegroundColor Cyan
$n = 0
$jobs = $fgJobs
foreach ($j in $jobs) {
    $n++
    if ($Script:WindowSpec) { Wait-PvWindow }
    if ($probeDelay) { Start-Sleep -Seconds $probeDelay }
    Write-Progress -Activity 'PieVa checks' -Status "$($j[0]) on $($j[1].host):$($j[1].port)" -PercentComplete ($n * 100 / [math]::Max(1, $jobs.Count))
    $r = $null
    try { $r = Invoke-PvCheck $j[0] $j[1] } catch { $r = New-PvResult $j[0] $j[1]; $r.error = $_.Exception.Message }
    if (-not $r) { continue }
    Complete-PvResult $r
    [void]$Script:Results.Add($r)
    Show-PvIssues $r
    Receive-PvBackground; Start-PvBackground
}
Write-Progress -Activity 'PieVa checks' -Completed
if ($bgRunning.Count -or $bgQueue.Count) { Write-Host '[*] Waiting for background dirsearch job(s) to finish...' -ForegroundColor Cyan }
while ($bgRunning.Count -or $bgQueue.Count) { Start-Sleep -Seconds 2; Receive-PvBackground; Start-PvBackground }
if (Test-Path $bgDir) { Remove-Item $bgDir -Recurse -Force -ErrorAction SilentlyContinue }

# ---- evidence + reports
Write-Host '[*] Writing evidence and reports...' -ForegroundColor Cyan
foreach ($r in $Script:Results) { Write-PvEvidence $r }
$Script:Meta.finished = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
$Script:Meta.checks = @($Script:Results | ForEach-Object { $_.check } | Sort-Object -Unique)
Write-PvJson
Write-PvCsvReports
try { Write-PvXlsx (Join-Path $Script:Out 'PieVa_VA_Report.xlsx') } catch { Write-Host "[!] XLSX failed: $($_.Exception.Message)" -ForegroundColor Yellow }
Write-PvHtml (Join-Path $Script:Out 'PieVa_VA_Report.html')

$tcAll = @(); foreach ($r in $Script:Results) { foreach ($t in $r.tests) { $tcAll += (Get-PvTestStatus $r $t.issue.key) } }
Write-Host ''
Write-Host ("[*] Test cases: {0} vulnerable, {1} manual, {2} not vulnerable" -f @($tcAll | Where-Object { $_ -eq 'Vulnerable' }).Count, @($tcAll | Where-Object { $_ -eq 'Manual Verification' }).Count, @($tcAll | Where-Object { $_ -eq 'Not Vulnerable' }).Count) -ForegroundColor Cyan
Write-Host "[+] Excel : $(Join-Path $Script:Out 'PieVa_VA_Report.xlsx')" -ForegroundColor Green
Write-Host "[+] HTML  : $(Join-Path $Script:Out 'PieVa_VA_Report.html')" -ForegroundColor Green
if ($Script:CanDraw -and -not $NoPng) { Write-Host "[+] PoCs  : $(Join-Path $Script:Out 'findings')  and  $(Join-Path $Script:Out 'not_vulnerable')" -ForegroundColor Green }
Write-Host "[+] Done. Results in $($Script:Out)" -ForegroundColor Green
