"""Database, NoSQL and container/orchestration API checks."""
from __future__ import annotations

import re

from .base import Check, issue, register
from .infra import nc_probe

DB_VERSION = issue(
    "db_version", "Database Service Version Disclosure", "Low", 3.7,
    "The database service discloses its product and version to unauthenticated clients and is reachable from "
    "the tested network segment.",
    "Restrict database ports to application servers only and keep the database patched.")

# ----------------------------------------------------------------------------- MySQL
MYSQL_EMPTY = issue(
    "mysql_empty", "MySQL/MariaDB Account With Empty Password", "Critical", 9.8,
    "A MySQL account (e.g. root) accepts an empty password from the network, giving full database access.",
    "Set strong passwords on all accounts, remove anonymous users and bind MySQL to trusted interfaces.")


@register
class MySQLCheck(Check):
    name = "mysql"
    title = "MySQL/MariaDB empty password, version disclosure"
    ports = (3306,)
    services = ("mysql",)
    tools = ("nmap",)

    def run(self, ctx, svc):
        r = ctx.result
        out = ctx.nmap("-sV --script mysql-info,mysql-empty-password").output
        r.tested(MYSQL_EMPTY, r"(is not allowed to connect|mysql-info:|Access denied)")
        if re.search(r"is not allowed to connect to this (MySQL|MariaDB) server", out):
            return ctx.note("Server restricts remote hosts")
        if re.search(r"account has empty password", out):
            r.add(MYSQL_EMPTY, r"account has empty password", detail=", ".join(re.findall(r"(\S+) account has empty password", out)))
        ver = re.search(r"Version:\s*(\S+)", out) or re.search(r"/tcp\s+open\s+mysql\s+(.+)$", out, re.M)
        if ver and re.search(r"\d", ver.group(1)):
            r.add(DB_VERSION, r"(Version:|/tcp\s+open\s+mysql)", detail=f"MySQL {ver.group(1).strip()}")


# ----------------------------------------------------------------------------- PostgreSQL
PG_TRUST = issue(
    "pg_trust", "PostgreSQL Accepts Login Without Password (trust auth)", "Critical", 9.8,
    "The PostgreSQL server allows the 'postgres' superuser to log in from the network without a password "
    "(trust authentication), giving full control and OS command execution (COPY ... PROGRAM).",
    "Change pg_hba.conf to scram-sha-256 for all remote entries and restrict listen_addresses.")


@register
class PostgresCheck(Check):
    name = "postgres"
    title = "PostgreSQL trust auth, version disclosure"
    ports = (5432,)
    services = ("postgresql",)

    def run(self, ctx, svc):
        r = ctx.result
        if ctx.tool("psql"):
            out = ctx.sh(f"PGCONNECT_TIMEOUT=10 psql -h {svc.host} -p {svc.port} -U postgres -w -c 'select version();'",
                         timeout=30).output
            r.tested(PG_TRUST, r"(no pg_hba\.conf entry|password authentication failed|no password supplied)")
            if re.search(r"^\s*PostgreSQL \d", out, re.M):
                r.add(PG_TRUST, r"PostgreSQL \d", detail=re.search(r"PostgreSQL [\d.]+", out).group(0))
            elif re.search(r"no pg_hba\.conf entry", out):
                ctx.note("pg_hba.conf rejects this client")
        if ctx.tool("nmap"):
            o2 = ctx.nmap("-sV").output
            ver = re.search(r"/tcp\s+open\s+postgresql\s+(.+)$", o2, re.M)
            if ver and re.search(r"\d", ver.group(1)):
                r.add(DB_VERSION, r"/tcp\s+open\s+postgresql", detail=ver.group(1).strip())


# ----------------------------------------------------------------------------- Oracle
ORACLE_TNS = issue(
    "oracle_tns", "Oracle TNS Listener Version Disclosure", "Low", 5.3,
    "The Oracle TNS listener discloses its version; older listeners may also be affected by TNS Poison "
    "(CVE-2012-1675) and SID enumeration.",
    "Restrict TCP/1521, set VALID_NODE_CHECKING_REGISTRATION and keep Oracle patched (CPU).")


@register
class OracleCheck(Check):
    name = "oracle"
    title = "Oracle TNS listener version"
    ports = (1521, 1526)
    services = ("oracle-tns", "oracle")
    tools = ("nmap",)

    def run(self, ctx, svc):
        out = ctx.nmap("-sV --script oracle-tns-version").output
        ver = re.search(r"oracle-tns-version:\s*(.+)", out) or re.search(r"/tcp\s+open\s+oracle-tns\s+(.+)$", out, re.M)
        if ver and re.search(r"\d", ver.group(1)):
            ctx.result.add(ORACLE_TNS, r"(oracle-tns-version:|/tcp\s+open\s+oracle-tns)", detail=ver.group(1).strip())


# ----------------------------------------------------------------------------- NoSQL
REDIS_NOAUTH = issue(
    "redis_noauth", "Redis Server Without Authentication", "Critical", 9.8,
    "The Redis server accepts commands without authentication, allowing data theft/modification and often "
    "remote code execution (CONFIG SET dir / MODULE LOAD, replication abuse).",
    "Enable requirepass/ACLs, enable protected-mode, bind to localhost or trusted interfaces.")
MONGO_NOAUTH = issue(
    "mongo_noauth", "MongoDB Without Authentication", "Critical", 9.8,
    "The MongoDB instance allows unauthenticated users to list and read databases.",
    "Enable authorization (security.authorization: enabled), bind to trusted interfaces.")
ES_NOAUTH = issue(
    "es_noauth", "Elasticsearch Cluster Without Authentication", "High", 8.6,
    "The Elasticsearch REST API is reachable without credentials, exposing all indices and cluster settings.",
    "Enable X-Pack security (xpack.security.enabled: true) and restrict TCP/9200.")
MEMCACHED_OPEN = issue(
    "memcached_open", "Memcached Exposed Without Authentication", "High", 7.5,
    "Memcached responds to unauthenticated commands, disclosing cached data and enabling UDP amplification "
    "DDoS (when UDP is enabled).",
    "Bind memcached to localhost, disable UDP (-U 0) and enable SASL if remote access is needed.")
COUCH_OPEN = issue(
    "couch_open", "CouchDB Database Listing Without Authentication", "High", 7.5,
    "CouchDB allows unauthenticated users to list databases (admin party / weak security objects).",
    "Create admin users, require valid_user, and restrict TCP/5984.")


@register
class RedisCheck(Check):
    name = "redis"
    title = "Redis unauthenticated access"
    ports = (6379,)
    services = ("redis",)

    def run(self, ctx, svc):
        r = ctx.result
        if ctx.tool("redis-cli"):
            out = ctx.run(f"redis-cli -h {svc.host} -p {svc.port} --no-raw INFO server", timeout=20).output
        else:
            out = nc_probe(ctx, ["INFO server", "QUIT"]).output
        r.tested(REDIS_NOAUTH, r"(NOAUTH|Authentication required|WRONGPASS)")
        if re.search(r"redis_version:", out):
            r.add(REDIS_NOAUTH, r"(redis_version:|os:|redis_mode:)", detail=re.search(r"redis_version:(\S+)", out).group(1))
        elif re.search(r"NOAUTH|Authentication required|WRONGPASS", out, re.I):
            ctx.note("Authentication is required")


@register
class MongoCheck(Check):
    name = "mongodb"
    title = "MongoDB unauthenticated access"
    ports = (27017, 27018)
    services = ("mongodb", "mongod")
    tools = ("nmap",)

    def run(self, ctx, svc):
        out = ctx.nmap("-sV --script mongodb-info,mongodb-databases").output
        ctx.result.tested(MONGO_NOAUTH, r"(requires authentication|Unauthorized|not authorized)")
        if re.search(r"mongodb-databases:\s*\n(\|.*\n)*?\|\s+(databases|name)", out) and \
                not re.search(r"(requires authentication|Unauthorized|not authorized)", out, re.I):
            ctx.result.add(MONGO_NOAUTH, r"\|\s+(databases|name|sizeOnDisk)")


@register
class ElasticCheck(Check):
    name = "elasticsearch"
    title = "Elasticsearch unauthenticated access"
    ports = (9200,)
    services = ("elasticsearch",)
    tools = ("curl",)

    def match(self, svc, settings):
        return svc.proto == "tcp" and (svc.port == 9200 or "elasticsearch" in (svc.product or "").lower())

    def run(self, ctx, svc):
        r = ctx.result
        scheme = "https" if svc.is_tls else "http"
        base = f"{scheme}://{svc.target}:{svc.port}"
        o = ctx.run(f"curl -sk -i -m 15 {base}/").output
        r.tested(ES_NOAUTH, r"^HTTP/\S+\s+401")
        if re.search(r'"cluster_name"', o) and re.search(r"^HTTP/\S+\s+200", o, re.M):
            ctx.run(f"curl -sk -m 15 '{base}/_cat/indices?v'")
            r.add(ES_NOAUTH, r'("cluster_name"|"number"|^health|HTTP/\S+\s+200)')
        elif re.search(r"^HTTP/\S+\s+401", o, re.M):
            ctx.note("Authentication required")
        else:
            r.status = r.status.NA


@register
class MemcachedCheck(Check):
    name = "memcached"
    title = "Memcached unauthenticated access"
    ports = (11211,)
    services = ("memcache", "memcached")
    tools = ("nc",)

    def run(self, ctx, svc):
        out = nc_probe(ctx, ["stats", "quit"]).output
        ctx.result.tested(MEMCACHED_OPEN, r"(Connection refused|^ERROR)")
        if re.search(r"^STAT version", out, re.M):
            ctx.result.add(MEMCACHED_OPEN, r"^STAT (version|pid|uptime|curr_items)",
                           detail=re.search(r"STAT version (\S+)", out).group(1))


@register
class CouchCheck(Check):
    name = "couchdb"
    title = "CouchDB unauthenticated database listing"
    ports = (5984, 6984)
    services = ("couchdb",)
    tools = ("curl",)

    def run(self, ctx, svc):
        scheme = "https" if svc.port == 6984 or svc.is_tls else "http"
        o = ctx.run(f"curl -sk -i -m 15 {scheme}://{svc.target}:{svc.port}/_all_dbs").output
        ctx.result.tested(COUCH_OPEN, r"(^HTTP/\S+\s+40[13]|unauthorized)")
        if re.search(r"^HTTP/\S+\s+200", o, re.M) and re.search(r"^\[", o, re.M):
            ctx.result.add(COUCH_OPEN, r"(^\[|HTTP/\S+\s+200)")


# ----------------------------------------------------------------------------- Containers / orchestration
DOCKER_API = issue(
    "docker_api", "Docker Remote API Exposed Without Authentication", "Critical", 10.0,
    "The Docker Engine API is reachable without TLS client authentication, allowing anyone to run privileged "
    "containers and take over the host.",
    "Disable the TCP socket or protect it with mutual TLS (--tlsverify), and firewall ports 2375/2376.")
K8S_ANON = issue(
    "k8s_anon", "Kubernetes API Server Allows Anonymous Access to Resources", "Critical", 9.8,
    "The Kubernetes API server grants anonymous users access to cluster resources.",
    "Disable anonymous auth (--anonymous-auth=false) or remove RBAC bindings for system:anonymous.")
K8S_VERSION = issue(
    "k8s_version", "Kubernetes API Version Disclosure", "Low", 5.3,
    "The /version endpoint discloses the Kubernetes version to unauthenticated users.",
    "Restrict API server exposure to trusted networks and keep the cluster up to date.")
KUBELET_ANON = issue(
    "kubelet_anon", "Kubelet API Allows Unauthenticated Access", "Critical", 9.8,
    "The kubelet API returns pod information without authentication; the same access often allows command "
    "execution inside containers (/run, /exec).",
    "Set --anonymous-auth=false and --authorization-mode=Webhook on every kubelet; disable the read-only port 10255.")
ETCD_OPEN = issue(
    "etcd_open", "etcd Key-Value Store Exposed Without Authentication", "Critical", 9.8,
    "The etcd API is accessible without client certificate authentication, exposing all cluster secrets.",
    "Require client certificate auth (--client-cert-auth) and restrict TCP/2379 to control-plane nodes.")


@register
class ContainerCheck(Check):
    name = "containers"
    title = "Docker API, Kubernetes API, kubelet, etcd exposure"
    ports = (2375, 2376, 6443, 10250, 10255, 2379)
    services = ("docker",)
    tools = ("curl",)

    def run(self, ctx, svc):
        r = ctx.result
        t, p = svc.target, svc.port
        if p in (2375, 2376) or svc.name == "docker":
            scheme = "https" if p == 2376 else "http"
            o = ctx.run(f"curl -sk -m 15 {scheme}://{t}:{p}/version").output
            r.tested(DOCKER_API, r"(HTTPS server|401|403|Forbidden)")
            if '"ApiVersion"' in o:
                r.add(DOCKER_API, r'"ApiVersion"')
        elif p == 6443:
            o = ctx.run(f"curl -sk -m 15 https://{t}:{p}/version").output
            if '"gitVersion"' in o:
                r.add(K8S_VERSION, r'"gitVersion"', detail=re.search(r'"gitVersion":\s*"([^"]+)"', o).group(1))
            o2 = ctx.run(f"curl -sk -m 15 https://{t}:{p}/api/v1/namespaces").output
            r.tested(K8S_ANON, r'("code":\s*40[13]|Forbidden|Unauthorized)')
            if '"kind": "NamespaceList"' in o2 or '"kind":"NamespaceList"' in o2:
                r.add(K8S_ANON, r'"kind":\s*"NamespaceList"')
        elif p in (10250, 10255):
            scheme = "https" if p == 10250 else "http"
            o = ctx.run(f"curl -sk -m 15 {scheme}://{t}:{p}/pods").output
            r.tested(KUBELET_ANON, r"(Unauthorized|Forbidden)")
            if re.search(r'"kind":\s*"PodList"', o):
                r.add(KUBELET_ANON, r'"kind":\s*"PodList"')
        elif p == 2379:
            o = ctx.run(f"curl -sk -m 15 http://{t}:{p}/version").output
            if "etcdserver" in o:
                o2 = ctx.run(f"curl -sk -m 15 -X POST http://{t}:{p}/v3/kv/range -d '{{\"key\":\"AA==\",\"range_end\":\"AA==\",\"keys_only\":true,\"limit\":5}}'").output
                if '"kvs"' in o2 or '"count"' in o2:
                    r.add(ETCD_OPEN, r'("kvs"|"count"|etcdserver)')
        if not r.steps:
            r.status = r.status.NA
