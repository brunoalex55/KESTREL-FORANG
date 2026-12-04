#!/usr/bin/env python3
"""artex-bridge — handoff automático Kestrel (stealth) -> Forang (C2).

Fluxo:
  1. Kestrel grava um foothold vivo em `sessions` (secret AES-GCM).
  2. Este daemon decifra o secret com a chave derivada de jwt.key.
  3. Registra/atualiza o alvo em `forang.webshell_targets` (grupo 'kestrel').
  4. Espelha os findings do Kestrel em `forang.findings`.
  5. Dedup idempotente em `forang.bridge_imports`; retry automático.
"""
import base64, hashlib, json, os, time, threading
import ipaddress, urllib.request, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
import psycopg2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KESTREL_DSN = os.environ["KESTREL_DSN"]
FORANG_DSN = os.environ["FORANG_DSN"]
JWT_KEY_FILE = "/opt/artex/bin/jwt.key"
INTERVAL = 5
STATS = {"started": time.time(), "sessions": 0, "findings": 0, "llm": 0, "handoff": 0, "deaths": 0,
         "last_error": "", "last_run": 0}

SCHEMA = """
CREATE TABLE IF NOT EXISTS bridge_imports (
    source     TEXT NOT NULL,
    source_id  BIGINT NOT NULL,
    target_id  BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source, source_id)
);
"""

def log(*a):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), *a, flush=True)

def connect(dsn):
    c = psycopg2.connect(dsn)
    c.autocommit = True
    return c

def master_key():
    raw = open(JWT_KEY_FILE, "rb").read()
    return hashlib.sha256(b"kestrel/sessions/v1\x00" + raw).digest()

def decrypt(stored, key):
    if not stored:
        return ""
    if not stored.startswith("gcm1:"):
        return stored  # legacy plaintext
    blob = base64.b64decode(stored[5:])
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, None).decode()

def parse_secret(stored, key):
    try:
        sec = json.loads(decrypt(stored, key))
        if isinstance(sec, dict):
            return sec
    except Exception as e:
        log("secret decrypt failed:", e)
    return {}

def poll_sessions(kc, fc, key):
    with kc.cursor() as cur:
        cur.execute("""
            SELECT s.id, s.kind, s.url, s.secret, s.lang, a.domain, a.ip, a.url,
                   COALESCE(s.created_by_task,0)
              FROM sessions s
              LEFT JOIN assets a ON a.id = s.host_asset_id
             WHERE s.status = 'alive' AND s.url <> ''
             ORDER BY s.id LIMIT 200
        """)
        rows = cur.fetchall()
    n = 0
    for sid, kind, url, stored, lang, domain, ip, asset_url, task_id in rows:
        sec = parse_secret(stored, key)
        real_lang = (sec.get("lang") or lang or "").lower()
        encrypted = bool(sec.get("key"))
        script_type = "php" if "php" in real_lang else "jsp" if "jsp" in real_lang else "aspx" if "aspx" in real_lang else "php"
        if encrypted:
            encoder = "aes"
            password = sec.get("key") or sec.get("password") or ""
        else:
            encoder = "raw"
            password = sec.get("password") or ""
        host = domain or ip or ""
        name = f"[K] {host or url}"[:180]
        note = json.dumps({
            "source": "kestrel", "session_id": sid, "kind": kind,
            "lang": real_lang, "variant": sec.get("variant"),
            "platform": sec.get("platform"), "asset_url": asset_url,
            "task_id": task_id,
            "synced_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }, ensure_ascii=False)
        with fc.cursor() as cur:
            cur.execute("SELECT target_id FROM bridge_imports WHERE source='kestrel.session' AND source_id=%s", (sid,))
            got = cur.fetchone()
            if got and got[0]:
                cur.execute("""UPDATE webshell_targets SET url=%s,password=%s,script_type=%s,
                                      encoder=%s,note=%s,alive=true,updated_at=now()
                                WHERE id=%s""",
                            (url, password, script_type, encoder, note, got[0]))
            else:
                cur.execute("""INSERT INTO webshell_targets
                                 (group_name,name,url,password,encoder,script_type,note,alive,last_check)
                               VALUES ('kestrel',%s,%s,%s,%s,%s,%s,true,%s) RETURNING id""",
                            (name, url, password, encoder, script_type, note,
                             time.strftime("%Y-%m-%d %H:%M:%S")))
                tid = cur.fetchone()[0]
                cur.execute("""INSERT INTO bridge_imports(source,source_id,target_id)
                               VALUES ('kestrel.session',%s,%s)
                               ON CONFLICT (source,source_id)
                               DO UPDATE SET target_id=EXCLUDED.target_id,updated_at=now()""", (sid, tid))
                n += 1
    STATS["sessions"] += n
    return n

def poll_findings(kc, fc):
    with kc.cursor() as cur:
        cur.execute("""
            SELECT id, task_id, vulnclass, name, severity, summary, evidence,
                   worker, asset_ids, status, report
              FROM findings ORDER BY id LIMIT 500
        """)
        rows = cur.fetchall()
    n = 0
    for (fid, task_id, vc, name, sev, summary, evidence, worker,
         asset_ids, status, report) in rows:
        with fc.cursor() as cur:
            cur.execute("SELECT target_id FROM bridge_imports WHERE source='kestrel.finding' AND source_id=%s", (fid,))
            got = cur.fetchone()
            if got and got[0]:
                cur.execute("""UPDATE findings SET vulnclass=%s,name=%s,severity=%s,summary=%s,
                                      evidence=%s,worker=%s,asset_ids=%s,status=%s,report=%s
                                WHERE id=%s""",
                            (vc, name, sev, summary, evidence, worker,
                             json.dumps(asset_ids or []), status, report, got[0]))
            else:
                cur.execute("""INSERT INTO findings
                                 (task_id,node_id,vulnclass,name,severity,summary,evidence,
                                  worker,asset_ids,status,report)
                               VALUES (NULL,NULL,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                            (vc, name, sev, summary, f"[via Kestrel task #{task_id}]\n{evidence or ''}",
                             worker, json.dumps(asset_ids or []), status, report))
                nid = cur.fetchone()[0]
                cur.execute("""INSERT INTO bridge_imports(source,source_id,target_id)
                               VALUES ('kestrel.finding',%s,%s)
                               ON CONFLICT (source,source_id)
                               DO UPDATE SET target_id=EXCLUDED.target_id,updated_at=now()""", (fid, nid))
                n += 1
    STATS["findings"] += n
    return n


LLM_FIELDS = ["id", "name", "format", "base_url", "proxy", "model", "api_key",
              "api_key_hint", "rate_per_second", "rate_per_minute", "context_window_k",
              "reasoning_effort", "thinking_type", "is_default", "priority",
              "pool_exclude", "streaming", "max_tokens", "max_tokens_field",
              "session_header_key", "retry_connect_attempts", "retry_connect_interval_ms",
              "retry_empty_attempts", "retry_empty_interval_ms", "retry_stream_attempts",
              "retry_stream_interval_ms"]
LLM_SYNC_FIELDS = [f for f in LLM_FIELDS if f not in ("id", "is_default")]


def _same(a, b):
    if isinstance(a, float) or isinstance(b, float):
        try:
            return float(a or 0) == float(b or 0)
        except Exception:
            return False
    if a is None:
        a = ""
    if b is None:
        b = ""
    return a == b


def poll_llm(kc, fc):
    """Mirror Kestrel LLM profiles into Forang (Kestrel is the source of truth)."""
    with kc.cursor() as cur:
        cur.execute("SELECT " + ",".join(LLM_FIELDS) + " FROM llm_profiles ORDER BY id")
        rows = cur.fetchall()
    n = 0
    keep = set()
    default_name = None
    for row in rows:
        d = dict(zip(LLM_FIELDS, row))
        ksid = d["id"]
        keep.add(ksid)
        if d["format"] == "ollama":
            # Forang has no 'ollama' format; its /v1 endpoint is OpenAI-compatible.
            d["format"] = "openai"
        if d["is_default"]:
            default_name = d["name"]
        with fc.cursor() as cur:
            cur.execute("SELECT " + ",".join(LLM_SYNC_FIELDS) +
                        " FROM llm_profiles WHERE name=%s", (d["name"],))
            ex = cur.fetchone()
        if ex is not None:
            exd = dict(zip(LLM_SYNC_FIELDS, ex))
            changed = any(not _same(d[f], exd[f]) for f in LLM_SYNC_FIELDS)
            if not changed:
                cur2 = fc.cursor()
                cur2.execute("SELECT id FROM llm_profiles WHERE name=%s", (d["name"],))
                tid = cur2.fetchone()[0]
                cur2.close()
            else:
                sets = ",".join("%s=%%s" % f for f in LLM_SYNC_FIELDS)
                with fc.cursor() as cur:
                    cur.execute("UPDATE llm_profiles SET " + sets + ",updated_at=now() WHERE name=%s",
                                [d[f] for f in LLM_SYNC_FIELDS] + [d["name"]])
                    cur.execute("SELECT id FROM llm_profiles WHERE name=%s", (d["name"],))
                    tid = cur.fetchone()[0]
                n += 1
        else:
            cols = ",".join(LLM_SYNC_FIELDS)
            ph = ",".join(["%s"] * len(LLM_SYNC_FIELDS))
            with fc.cursor() as cur:
                cur.execute("INSERT INTO llm_profiles(" + cols + ") VALUES(" + ph + ") RETURNING id",
                            [d[f] for f in LLM_SYNC_FIELDS])
                tid = cur.fetchone()[0]
            n += 1
        with fc.cursor() as cur:
            cur.execute("""INSERT INTO bridge_imports(source,source_id,target_id)
                           VALUES ('kestrel.llm_profile',%s,%s)
                           ON CONFLICT (source,source_id)
                           DO UPDATE SET target_id=EXCLUDED.target_id,updated_at=now()""",
                        (ksid, tid))
    # Enforce the single default coming from Kestrel.
    if default_name:
        with fc.cursor() as cur:
            cur.execute("UPDATE llm_profiles SET is_default=false WHERE is_default=true AND name<>%s",
                        (default_name,))
            cur.execute("UPDATE llm_profiles SET is_default=true WHERE name=%s", (default_name,))
    # Remove profiles that were previously mirrored but no longer exist in Kestrel.
    with fc.cursor() as cur:
        cur.execute("SELECT source_id,target_id FROM bridge_imports WHERE source='kestrel.llm_profile'")
        old = cur.fetchall()
    for sid, tid in old:
        if sid not in keep:
            with fc.cursor() as cur:
                cur.execute("DELETE FROM llm_profiles WHERE id=%s", (tid,))
                cur.execute("DELETE FROM bridge_imports WHERE source='kestrel.llm_profile' AND source_id=%s", (sid,))
            n += 1
    STATS["llm"] = n
    return n



FORANG_BRIDGE_URL = os.environ.get(
    "FORANG_BRIDGE_URL", "http://127.0.0.1:8789/api/bridge/handoff")
BRIDGE_TOKEN = os.environ.get("ARTEX_BRIDGE_TOKEN", "")
_handoff_warned = set()


def _post_handoff(payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        FORANG_BRIDGE_URL, data=data, method="POST",
        headers={"Content-Type": "application/json",
                 "X-Bridge-Token": BRIDGE_TOKEN})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode())


def _host_of(url):
    try:
        return (urllib.parse.urlparse(url).hostname or "").strip()
    except Exception:
        return ""


def _is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except Exception:
        return False


def _scope_for(kc, ktask):
    with kc.cursor() as cur:
        cur.execute("""
            SELECT DISTINCT COALESCE(a.root_domain,''), COALESCE(a.domain,''),
                   COALESCE(a.ip,''), COALESCE(s.url,'')
              FROM sessions s LEFT JOIN assets a ON a.id = s.host_asset_id
             WHERE s.created_by_task=%s AND s.status='alive' AND s.url <> ''
        """, (ktask,))
        rows = cur.fetchall()
    seen, scope = set(), []

    def add(kind, domain, value):
        key = (kind, domain, value)
        if key in seen:
            return
        seen.add(key)
        scope.append({"kind": kind, "domain": domain, "value": value})

    for root, domain, ip, url in rows:
        host = domain or _host_of(url)
        if root:
            add("root_domain", root, "")
        if host:
            if _is_ip(host):
                add("ip", "", host)
            elif root and host == root:
                pass
            elif root and host.endswith("." + root):
                add("subdomain", host, "")
            elif not root:
                add("root_domain", host, "")
        if ip:
            add("ip", "", str(ip))
    return scope


def poll_handoffs(kc, fc):
    """Create one PAUSED Forang task per Kestrel task with a live foothold."""
    with kc.cursor() as cur:
        cur.execute("""
            SELECT t.id, t.name, t.goal
              FROM tasks t
             WHERE EXISTS (SELECT 1 FROM sessions s
                            WHERE s.created_by_task=t.id
                              AND s.status='alive' AND s.url <> '')
             ORDER BY t.id LIMIT 50
        """)
        tasks = cur.fetchall()
    n = 0
    for ktid, tname, tgoal in tasks:
        with fc.cursor() as cur:
            cur.execute("SELECT target_id FROM bridge_imports "
                        "WHERE source='kestrel.task' AND source_id=%s", (ktid,))
            got = cur.fetchone()
        mapped = got[0] if got else None

        with kc.cursor() as cur:
            cur.execute("SELECT id,url FROM sessions WHERE created_by_task=%s "
                        "AND status='alive' AND url <> '' ORDER BY id", (ktid,))
            sessions = cur.fetchall()
            cur.execute("SELECT id FROM findings WHERE task_id=%s", (ktid,))
            ks_findings = [r[0] for r in cur.fetchall()]
        if not sessions:
            continue
        sids = [r[0] for r in sessions]

        with fc.cursor() as cur:
            cur.execute("SELECT source_id,target_id FROM bridge_imports "
                        "WHERE source='kestrel.session' AND source_id = ANY(%s) "
                        "AND target_id IS NOT NULL", (sids,))
            target_ids = [r[1] for r in cur.fetchall()]
            fids = []
            if ks_findings:
                cur.execute("SELECT target_id FROM bridge_imports "
                            "WHERE source='kestrel.finding' AND source_id = ANY(%s) "
                            "AND target_id IS NOT NULL", (ks_findings,))
                fids = [r[0] for r in cur.fetchall()]

        if mapped:
            # Same Kestrel task: attach footholds/findings discovered later.
            with fc.cursor() as cur:
                if target_ids:
                    cur.execute("UPDATE webshell_targets SET task_id=%s, updated_at=now() "
                                "WHERE id = ANY(%s) AND task_id IS NULL", (mapped, target_ids))
                if fids:
                    cur.execute("UPDATE findings SET task_id=%s "
                                "WHERE id = ANY(%s) AND task_id IS NULL", (mapped, fids))
            continue
        if not BRIDGE_TOKEN:
            continue

        scope = _scope_for(kc, ktid)
        host = ""
        for _sid, url in sessions:
            host = host or _host_of(url)
        label = (tname or "").strip() or host or ("task %d" % ktid)
        scope_text = ", ".join(
            (s.get("domain") or s.get("value") or "") for s in scope) or host or "n/a"

        description = (
            "Handoff from Kestrel task #%d — %s\n\n"
            "Kestrel objective:\n%s\n\n"
            "Footholds imported: %d (Webshell Manager, group \"kestrel\")\n"
            "Mirrored findings: %d\n"
            "Scope: %s\n\n"
            "This task is PAUSED for operator approval. "
            "Nothing runs until you press Resume."
        ) % (ktid, label, tgoal or "(not set)", len(sessions), len(fids), scope_text)

        goal = (
            "Continue the authorized engagement from the foothold(s) Kestrel "
            "already obtained. Do not repeat the initial reconnaissance; start "
            "from the imported session(s) in Webshell Manager (group \"kestrel\").\n\n"
            "Original Kestrel objective:\n%s\n\n"
            "Post-exploitation playbook (runs only after operator approval):\n"
            "1. Verify each imported foothold with id / whoami / hostname; record "
            "the target and privilege level it represents.\n"
            "2. Enumerate the host: OS, users, privileges, network position, "
            "services, credentials and config files.\n"
            "3. Escalate privileges where possible; record each attempt and its evidence.\n"
            "4. Establish persistence with explicit removal steps, then verify it survives.\n"
            "5. Upgrade the foothold to a C2 beacon when supported "
            "(auto_escalate / escalate_to_c2).\n"
            "6. Report every confirmed finding with evidence and a retest procedure.\n\n"
            "Constraints:\n"
            "- Stay within the original scope; never touch out-of-scope hosts, "
            "third-party CDNs or DNS.\n"
            "- Preserve the original read-only limits: no destructive writes, "
            "no data modification.\n"
            "- Nothing executes until the operator resumes this task."
        ) % (tgoal or "(not set)")

        payload = {
            "kestrel_task_id": ktid,
            "name": ("[Kestrel #%d] %s" % (ktid, label))[:180],
            "description": description,
            "goal": goal,
            "scope": scope,
            "session_target_ids": target_ids,
            "finding_ids": fids,
            "context": {
                "kestrel_task_id": ktid,
                "kestrel_name": tname,
                "kestrel_goal": tgoal,
                "sessions": [{"id": sid, "url": url} for sid, url in sessions],
                "session_count": len(sessions),
                "finding_count": len(fids),
                "scope": scope,
            },
        }
        try:
            res = _post_handoff(payload)
        except Exception as e:
            key = (ktid, str(e))
            if key not in _handoff_warned:
                _handoff_warned.add(key)
                log("handoff task %d failed: %s" % (ktid, e))
            continue
        ftid = res.get("task_id")
        if not ftid:
            continue
        with fc.cursor() as cur:
            cur.execute("""INSERT INTO bridge_imports(source,source_id,target_id)
                           VALUES('kestrel.task',%s,%s)
                           ON CONFLICT (source,source_id) DO UPDATE
                           SET target_id=EXCLUDED.target_id, updated_at=now()""",
                        (ktid, ftid))
            if target_ids:
                cur.execute("UPDATE webshell_targets SET task_id=%s, updated_at=now() "
                            "WHERE id = ANY(%s) AND task_id IS NULL", (ftid, target_ids))
            if fids:
                cur.execute("UPDATE findings SET task_id=%s "
                            "WHERE id = ANY(%s) AND task_id IS NULL", (ftid, fids))
        n += 1
        log("handoff task created: kestrel #%d -> forang #%s (paused)" % (ktid, ftid))
    STATS["handoff"] = STATS.get("handoff", 0) + n
    return n


def poll_deaths(kc, fc):
    """Propagate dead Kestrel sessions to the imported C2 targets."""
    with fc.cursor() as cur:
        cur.execute("SELECT source_id,target_id FROM bridge_imports "
                    "WHERE source='kestrel.session' AND target_id IS NOT NULL")
        rows = cur.fetchall()
    n = 0
    for sid, tid in rows:
        with kc.cursor() as cur:
            cur.execute("SELECT status,url FROM sessions WHERE id=%s", (sid,))
            ks = cur.fetchone()
        dead = ks is None or ks[0] != "alive" or not ks[1]
        if not dead:
            continue
        with fc.cursor() as cur:
            cur.execute("SELECT alive,note,task_id FROM webshell_targets WHERE id=%s", (tid,))
            row = cur.fetchone()
        if not row:
            continue
        alive, note, ftask = row
        try:
            obj = json.loads(note) if note else {}
            if not isinstance(obj, dict):
                obj = {"raw": note}
        except Exception:
            obj = {"raw": note}
        if not alive and obj.get("revoked_at"):
            continue
        obj["revoked_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        obj["session_status"] = "dead"
        with fc.cursor() as cur:
            cur.execute("UPDATE webshell_targets SET alive=false, note=%s, updated_at=now() "
                        "WHERE id=%s", (json.dumps(obj, ensure_ascii=False), tid))
        n += 1
        log("session #%d dead -> webshell target #%d revoked" % (sid, tid))
        if not ftask:
            continue
        with fc.cursor() as cur:
            cur.execute("SELECT exploration_id FROM tasks WHERE id=%s", (ftask,))
            exp = cur.fetchone()
        if not exp:
            continue
        meta = json.dumps({"event": "session_lost", "session_id": sid, "target_id": tid})
        with fc.cursor() as cur:
            cur.execute("""SELECT 1 FROM activity
                           WHERE exploration_id=%s
                             AND metadata->>'event'='session_lost'
                             AND metadata->>'session_id'=%s LIMIT 1""",
                        (exp[0], str(sid)))
            if cur.fetchone() is None:
                cur.execute("""INSERT INTO activity(exploration_id,worker,kind,summary,detail,metadata)
                               VALUES(%s,'bridge','handoff',%s,%s,%s)""",
                            (exp[0],
                             "Kestrel session #%d is dead — foothold removed" % sid,
                             "The imported webshell target was marked offline. "
                             "Re-validate or re-obtain access.", meta))
    STATS["deaths"] = STATS.get("deaths", 0) + n
    return n


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(STATS).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

def main():
    threading.Thread(target=lambda: HTTPServer(("127.0.0.1", 8799), H).serve_forever(),
                     daemon=True).start()
    key = master_key()
    kc = fc = None
    while True:
        try:
            if kc is None or kc.closed:
                kc = connect(KESTREL_DSN)
            if fc is None or fc.closed:
                fc = connect(FORANG_DSN)
                with fc.cursor() as cur:
                    cur.execute(SCHEMA)
            ns = poll_sessions(kc, fc, key)
            nf = poll_findings(kc, fc)
            nl = poll_llm(kc, fc)
            nh = poll_handoffs(kc, fc)
            nd = poll_deaths(kc, fc)
            if ns or nf or nh or nd:
                log("handoff: sessions=%d findings=%d llm=%d tasks=%d deaths=%d"
                    % (ns, nf, nl, nh, nd))
            STATS["last_error"] = ""
        except Exception as e:
            STATS["last_error"] = str(e)
            log("error:", e)
            for c in (kc, fc):
                try:
                    c and c.close()
                except Exception:
                    pass
            kc = fc = None
        STATS["last_run"] = int(time.time())
        time.sleep(INTERVAL)

if __name__ == "__main__":
    main()
