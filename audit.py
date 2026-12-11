#!/usr/bin/env python3
"""Read-only retrieval audit for SQLite knowledge bases.

One file, Python standard library only, no network code.

Commands
  demo       build the public demo corpus in an output folder and audit it
  inventory  describe chosen SQLite files (and, optionally, Claude/MCP config files)
  checks     run mapped retrieval checks and a question bench (needs a mapping file)

Every command accepts --plan: it prints what would be opened, then stops.
Source files are opened with SQLite's read-only URI (mode=ro) and PRAGMA query_only.
The report and results are written to a separate folder (--out).
"""

import argparse
import datetime as _dt
import hashlib
import html
import importlib.util
import json
import os
import platform
import re
import signal
import sys
import time
from pathlib import Path

try:
    import sqlite3
except ImportError:  # some Python builds ship without it
    sys.stderr.write(
        "This Python has no sqlite3 module. Install the standard python.org build "
        "(it includes sqlite3 with FTS5), then run the kit again. Nothing was opened.\n")
    sys.exit(2)

KIT_VERSION = "0.3.0"
KIT_DIR = Path(__file__).resolve().parent
DB_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".db3")
DEFAULT_EXCLUDES = ("*backup*", "*bak*", "*.old", "*copy*")
GENERIC_COLUMNS = {"id", "rowid", "name", "title", "text", "body", "description", "created_at",
                   "updated_at", "date", "type", "kind", "status", "value", "notes", "content"}
VECTOR_MODULES = ("vec0", "vss0", "vss", "vector", "vec", "vectorlite", "hnsw")
LEGAL_SUFFIXES = {"inc", "incorporated", "llc", "lc", "ltd", "limited", "co", "corp",
                  "corporation", "company", "plc", "l l c"}

STOP = {"flag": False}


# ---------------------------------------------------------------- console

def say(msg=""):
    try:
        print(msg)
    except UnicodeEncodeError:
        print(msg.encode("ascii", "replace").decode("ascii"))


def _on_sigint(signum, frame):
    if STOP["flag"]:
        raise KeyboardInterrupt
    STOP["flag"] = True
    say("\nStopping after the current query (press Ctrl+C again to quit at once).")


# ---------------------------------------------------------------- environment

def environment():
    info = {"python": platform.python_version(), "platform": platform.platform(),
            "sqlite_version": sqlite3.sqlite_version, "fts5": False}
    con = sqlite3.connect(":memory:")
    try:
        con.execute("CREATE VIRTUAL TABLE t USING fts5(a)")
        info["fts5"] = True
    except sqlite3.OperationalError:
        pass
    finally:
        con.close()
    return info


def require_fts5(env):
    if not env["fts5"]:
        sys.stderr.write(
            "SQLite %s in this Python was built without FTS5. FTS checks and the bench "
            "need it. Use a python.org build of Python 3.9 or later. Nothing was opened.\n"
            % env["sqlite_version"])
        sys.exit(2)


# ---------------------------------------------------------------- files, headers, fingerprints

def read_header(path):
    """Read the 100-byte SQLite header without opening the database."""
    with open(path, "rb") as fh:
        h = fh.read(100)
    if len(h) < 100 or not h.startswith(b"SQLite format 3\x00"):
        return {"sqlite": False}
    page_size = int.from_bytes(h[16:18], "big")
    if page_size == 1:
        page_size = 65536
    enc = {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}.get(int.from_bytes(h[56:60], "big"), "unknown")
    write_v, read_v = h[18], h[19]
    return {
        "sqlite": True,
        "page_size": page_size,
        "journal": "wal" if read_v == 2 or write_v == 2 else "rollback",
        "change_counter": int.from_bytes(h[24:28], "big"),
        "page_count": int.from_bytes(h[28:32], "big"),
        "encoding": enc,
        "user_version": int.from_bytes(h[60:64], "big"),
        "application_id": int.from_bytes(h[68:72], "big"),
        "written_by_sqlite": int.from_bytes(h[96:100], "big"),
    }


def fingerprint(path, full=False):
    st = os.stat(path)
    fp = {"size": st.st_size, "mtime_ns": st.st_mtime_ns}
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        if full or st.st_size <= 2 * 1024 * 1024:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
            fp["sha256"] = h.hexdigest()
            fp["hash_scope"] = "full file"
        else:
            h.update(fh.read(1 << 20))
            fh.seek(-(1 << 20), os.SEEK_END)
            h.update(fh.read(1 << 20))
            fp["sha256"] = h.hexdigest()
            fp["hash_scope"] = "first and last MiB"
    return fp


def list_dir(folder, skip=None):
    out = {}
    for entry in os.scandir(folder):
        if not entry.is_file():
            continue
        p = Path(entry.path).resolve()
        if skip and (p == skip or skip in p.parents):
            continue
        st = entry.stat()
        out[entry.name] = [st.st_size, st.st_mtime_ns]
    return out


def diff_dir(before, after):
    created = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(n for n in set(before) & set(after) if before[n] != after[n])
    return {"created": created, "removed": removed, "changed": changed}


def matches_any(name, patterns):
    import fnmatch
    low = name.lower()
    return any(fnmatch.fnmatch(low, p.lower()) for p in patterns)


def find_dbs(root, excludes):
    found, skipped = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        skipped += [str(Path(dirpath) / d) for d in dirnames if matches_any(d, excludes)]
        dirnames[:] = [d for d in dirnames if not matches_any(d, excludes) and not d.startswith(".")]
        for f in filenames:
            if f.lower().endswith(DB_SUFFIXES):
                p = Path(dirpath) / f
                if matches_any(f, excludes):
                    skipped.append(str(p))
                else:
                    found.append(p.resolve())
    return sorted(found), skipped


# ---------------------------------------------------------------- read-only connection

class Policy:
    def __init__(self, wal_sidecars_ok=False, ingestion_stopped=False, max_seconds=20.0):
        self.wal_sidecars_ok = wal_sidecars_ok
        self.ingestion_stopped = ingestion_stopped
        self.max_seconds = max_seconds


def open_readonly(path, policy):
    """Return (connection or None, mode description, note)."""
    path = Path(path).resolve()
    hdr = read_header(path)
    if not hdr.get("sqlite"):
        return None, "not opened", "Not a SQLite 3 file (header check)."
    wal_sidecars = [s for s in ("-wal", "-shm") if Path(str(path) + s).exists()]
    query = "?mode=ro"
    note = "Opened with mode=ro and PRAGMA query_only."
    if hdr["journal"] == "wal" and len(wal_sidecars) < 2:
        if policy.ingestion_stopped:
            query = "?mode=ro&immutable=1"
            note = ("WAL database without -wal/-shm files, opened with immutable=1 because "
                    "--ingestion-stopped was given: SQLite takes no locks and creates no files. "
                    "Results are wrong if anything writes to the file during the run.")
        elif policy.wal_sidecars_ok:
            note = ("WAL database opened with mode=ro after --wal-sidecars-ok: SQLite creates "
                    "the -wal and -shm files next to it and leaves them there.")
        else:
            return None, "skipped", (
                "WAL database with no -wal/-shm files next to it. Opening it, even read-only, "
                "would make SQLite create those two files. Not opened. Re-run with "
                "--ingestion-stopped if nothing writes to it, or --wal-sidecars-ok to accept "
                "the two files, or point the kit at a copy.")
    elif hdr["journal"] == "wal":
        note = ("WAL database whose -wal and -shm files already exist (a writer has it open, or "
                "did): opened with mode=ro; SQLite reads them as any reader does.")
    uri = path.as_uri() + query
    con = sqlite3.connect(uri, uri=True, timeout=2.0)
    con.execute("PRAGMA query_only = ON")
    return con, query.lstrip("?"), note


def run_query(con, sql, params=(), max_seconds=20.0, many=True):
    deadline = time.monotonic() + max_seconds

    def guard():
        return 1 if (STOP["flag"] or time.monotonic() > deadline) else 0

    con.set_progress_handler(guard, 10000)
    try:
        cur = con.execute(sql, params)
        return cur.fetchall() if many else cur.fetchone()
    finally:
        con.set_progress_handler(None, 0)


# ---------------------------------------------------------------- inventory

def parse_fts_options(sql):
    m = re.search(r"USING\s+(\w+)\s*\((.*)\)\s*;?\s*$", sql, re.I | re.S)
    if not m:
        return None, [], {}
    module, body = m.group(1).lower(), m.group(2)
    parts, depth, cur, quote = [], 0, "", None
    for ch in body:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    cols, opts = [], {}
    for p in parts:
        if "=" in p:
            k, v = p.split("=", 1)
            opts[k.strip().lower()] = v.strip().strip("'\"")
        else:
            cols.append(p.split()[0].strip("'\"`[]"))
    return module, cols, opts


def table_rows_estimate(con, stat1, table, exact, max_seconds):
    if exact:
        try:
            n = run_query(con, 'SELECT count(*) FROM "%s"' % table.replace('"', '""'),
                          max_seconds=max_seconds, many=False)[0]
            return {"value": n, "source": "exact count (--exact)"}
        except sqlite3.OperationalError as e:
            return {"value": None, "source": "count interrupted: %s" % e}
    if table in stat1:
        return {"value": stat1[table], "source": "sqlite_stat1 (as of the last ANALYZE)"}
    return {"value": None, "source": "unknown: no sqlite_stat1 row; --exact counts it"}


def inventory_db(label, path, policy, exact=False):
    path = Path(path).resolve()
    hdr = read_header(path)
    entry = {"label": label, "file": path.name, "header": hdr}
    con, mode, note = open_readonly(path, policy)
    entry["open_mode"], entry["open_note"] = mode, note
    if con is None:
        return entry, None
    master = run_query(con, "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")
    stat1 = {}
    if any(r[1] == "sqlite_stat1" for r in master):
        for tbl, idx, stat in run_query(con, "SELECT tbl, idx, stat FROM sqlite_stat1"):
            try:
                stat1.setdefault(tbl, int(str(stat).split()[0]))
            except ValueError:
                pass
    fts, vtables = [], {}
    for typ, name, tbl, sql in master:
        if typ == "table" and sql and sql.upper().startswith("CREATE VIRTUAL TABLE"):
            module, cols, opts = parse_fts_options(sql)
            vtables[name] = module
            if module in ("fts5", "fts4", "fts3"):
                content = opts.get("content")
                if module == "fts5":
                    mode_ = ("contentless" if content == "" else
                             "external content (%s)" % content if content else "stores its own content")
                else:
                    mode_ = "external content (%s)" % content if content else "stores its own content"
                sync = [r[1] for r in master if r[0] == "trigger" and content and
                        r[2] == content and r[3] and name in r[3]]
                fts.append({"name": name, "module": module, "columns": cols,
                            "content": content, "content_rowid": opts.get("content_rowid", "rowid"),
                            "tokenizer": opts.get("tokenize", "unicode61 (default)"),
                            "prefix": opts.get("prefix"), "detail": opts.get("detail", "full"),
                            "columnsize": opts.get("columnsize", "1"), "mode": mode_,
                            "sync_triggers": sync})
    shadow = set()
    for f in fts:
        for suf in ("_data", "_idx", "_content", "_docsize", "_config", "_segments", "_segdir", "_stat"):
            shadow.add(f["name"] + suf)
    tables = []
    for typ, name, tbl, sql in master:
        if typ != "table" or name.startswith("sqlite_") or name in shadow or name in vtables:
            continue
        cols = run_query(con, 'PRAGMA table_info("%s")' % name.replace('"', '""'))
        idx = run_query(con, 'PRAGMA index_list("%s")' % name.replace('"', '""'))
        fks = run_query(con, 'PRAGMA foreign_key_list("%s")' % name.replace('"', '""'))
        tables.append({
            "name": name,
            "columns": [{"name": c[1], "type": c[2], "pk": bool(c[5])} for c in cols],
            "indexes": [i[1] for i in idx],
            "foreign_keys": [{"column": f[3], "references": "%s.%s" % (f[2], f[4])} for f in fks],
            "rows": table_rows_estimate(con, stat1, name, exact, policy.max_seconds),
        })
    vectors = []
    for name, module in vtables.items():
        if module in VECTOR_MODULES:
            vectors.append({"table": name, "evidence": "virtual table using module %s" % module})
    for t in tables:
        for c in t["columns"]:
            looks = re.search(r"embed|vector|vec$|_vec", c["name"], re.I)
            if (c["type"] or "").upper() == "BLOB" or looks:
                try:
                    lens = [r[0] for r in run_query(
                        con, 'SELECT length("%s") FROM "%s" WHERE "%s" IS NOT NULL LIMIT 20'
                        % (c["name"], t["name"], c["name"]), max_seconds=policy.max_seconds)]
                except sqlite3.OperationalError:
                    lens = []
                if lens and len(set(lens)) == 1 and lens[0] and lens[0] % 4 == 0 and lens[0] >= 64:
                    vectors.append({"table": t["name"], "column": c["name"],
                                    "evidence": "fixed-length values of %d bytes in a 20-row sample "
                                                "(%d dimensions if float32)" % (lens[0], lens[0] // 4)})
    entry.update({
        "tables": tables,
        "views": [r[1] for r in master if r[0] == "view"],
        "triggers": [{"name": r[1], "table": r[2]} for r in master if r[0] == "trigger"],
        "fts": fts,
        "other_virtual_tables": [{"name": n, "module": m} for n, m in vtables.items()
                                 if m not in ("fts5", "fts4", "fts3")],
        "vectors": {"found": bool(vectors), "items": vectors},
        "stat1_present": bool(stat1),
    })
    return entry, con


def candidate_relations(db_entries):
    seen = {}
    for db in db_entries:
        for t in db.get("tables", []):
            for c in t["columns"]:
                n = c["name"].lower()
                if n in GENERIC_COLUMNS:
                    continue
                seen.setdefault(n, []).append("%s.%s.%s" % (db["label"], t["name"], c["name"]))
    rels = [{"column": k, "where": v, "label": "candidate relation, to confirm"}
            for k, v in sorted(seen.items()) if len(v) > 1]
    for db in db_entries:
        for t in db.get("tables", []):
            for fk in t["foreign_keys"]:
                rels.append({"column": fk["column"], "where": ["%s.%s.%s" % (db["label"], t["name"], fk["column"]),
                                                               "%s.%s" % (db["label"], fk["references"])],
                             "label": "declared foreign key"})
    return rels


# ---------------------------------------------------------------- Claude / MCP config (static)

SECRET_ARG = re.compile(r"(?i)(key|token|secret|passw|bearer|auth)")
SECRET_VALUE = re.compile(r"^(?=.*\d)(?=.*[A-Za-z])[A-Za-z0-9_\-\.]{24,}$")


def mask_arg(a, prev):
    s = str(a)
    if "=" in s and SECRET_ARG.search(s.split("=", 1)[0]):
        return s.split("=", 1)[0] + "=[masked]"
    if prev is not None and SECRET_ARG.search(str(prev)):
        return "[masked]"
    if SECRET_VALUE.match(s):
        return "[masked]"
    return s


def read_frontmatter(path):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {}
    m = re.match(r"^---\s*\n(.*?)\n---", text, re.S)
    out = {}
    if m:
        for line in m.group(1).splitlines():
            if ":" in line and not line.startswith(" "):
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip().strip("'\"")
    return out


def config_files(target):
    t = Path(target)
    if t.is_file():
        return [t]
    names = [".mcp.json", "claude_desktop_config.json", ".claude/settings.json",
             ".claude/settings.local.json", ".claude.json"]
    out = [t / n for n in names if (t / n).is_file()]
    for pattern in (".claude/skills/*/SKILL.md", ".claude/agents/*.md", ".claude/commands/*.md"):
        out += sorted(t.glob(pattern))
    return out


def mcp_inventory(targets):
    servers, perms, skills, agents, commands, files_read, errors = [], [], [], [], [], [], []
    for target in targets:
        for f in config_files(target):
            files_read.append(f.name if f.suffix == ".json" else "/".join(f.parts[-3:]))
            if f.suffix == ".md":
                fm = read_frontmatter(f)
                item = {"name": fm.get("name") or f.parent.name if f.name == "SKILL.md" else fm.get("name") or f.stem,
                        "description": fm.get("description", "")[:240],
                        "allowed_tools": fm.get("allowed-tools") or fm.get("tools") or "not declared"}
                kind = f.parts[-3] if f.name == "SKILL.md" else f.parts[-2]
                (skills if kind == "skills" else agents if kind == "agents" else commands).append(item)
                continue
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError) as e:
                errors.append("%s: %s" % (f.name, e))
                continue
            for name, s in (data.get("mcpServers") or {}).items():
                args, prev = [], None
                for a in s.get("args", []) or []:
                    args.append(mask_arg(a, prev))
                    prev = a
                servers.append({
                    "name": name, "file": f.name,
                    "transport": s.get("type") or ("http" if s.get("url") else "stdio"),
                    "command": s.get("command"), "args": args,
                    "url": re.sub(r"([?&][^=]*(key|token)[^=]*=)[^&]+", r"\1[masked]", s.get("url", ""), flags=re.I) or None,
                    "env": {k: "[masked]" for k in (s.get("env") or {})},
                    "headers": {k: "[masked]" for k in (s.get("headers") or {})},
                })
            p = data.get("permissions") or {}
            for kind in ("allow", "ask", "deny"):
                for rule in p.get(kind, []) or []:
                    perms.append({"file": f.name, "kind": kind, "rule": rule})
            for name in (data.get("enabledMcpjsonServers") or []):
                perms.append({"file": f.name, "kind": "enabled server", "rule": name})
    declared_tools = sorted({r["rule"] for r in perms if str(r["rule"]).startswith("mcp__")})
    return {
        "files_read": files_read,
        "configured": servers,
        "declared": declared_tools,
        "permissions_configured": perms,
        "skills": skills, "agents": agents, "commands": commands,
        "behaviour_verified": [],
        "not_examined": [
            "Tool lists returned by each server at run time (tools/list): this mode starts no server.",
            "Server source code, what each tool reads or writes, and its result limits.",
            "Whether configured permissions match what the tools can do.",
            "Agent and skill instructions, beyond their declared names and tools.",
        ],
        "errors": errors,
        "secrets": "Values of env, headers and secret-looking arguments are replaced by [masked] before anything is written.",
    }


# ---------------------------------------------------------------- checks

def normalise_entity(s):
    s = (s or "").casefold().replace("&", " and ")
    s = re.sub(r"[^\w\s]", " ", s)
    toks = s.split()
    while toks and toks[-1] in LEGAL_SUFFIXES:
        toks.pop()
    return " ".join(toks)


def finding(check_id, title, label, status, observation="", interpretation="", consequence="",
            details=None, scope=""):
    return {"id": check_id, "title": title, "label": label, "status": status,
            "observation": observation, "interpretation": interpretation,
            "consequence": consequence, "details": details or [], "scope": scope}


def columns_of(con, table):
    try:
        return [r[1] for r in run_query(con, 'PRAGMA table_info("%s")' % table.replace('"', '""'))]
    except sqlite3.OperationalError:
        return []


def check_fts_sync(con, db_label, fts_info, limit, policy):
    name = fts_info["name"]
    title = "Index coverage of %s.%s" % (db_label, name)
    if fts_info["module"] != "fts5":
        return finding("fts_sync", title, "not measured", "skipped",
                       observation="%s table: this kit measures FTS5 only." % fts_info["module"].upper())
    if fts_info["mode"] == "contentless":
        return finding("fts_sync", title, "not measurable", "skipped",
                       observation="Contentless FTS5 table: no source table to compare with.")
    if not fts_info["content"]:
        return finding("fts_sync", title, "not applicable", "skipped",
                       observation="The index stores its own content, so it cannot drift from a source table.")
    if fts_info["columnsize"] == "0":
        return finding("fts_sync", title, "not measurable", "skipped",
                       observation="columnsize=0: the %s_docsize table does not exist." % name)
    src, rid = fts_info["content"], fts_info["content_rowid"]
    q = lambda s: s.replace('"', '""')
    missing_sql = ('SELECT "%s" FROM "%s" WHERE "%s" NOT IN (SELECT id FROM "%s_docsize")'
                   % (q(rid), q(src), q(rid), q(name)))
    stale_sql = ('SELECT id FROM "%s_docsize" WHERE id NOT IN (SELECT "%s" FROM "%s")'
                 % (q(name), q(rid), q(src)))
    try:
        missing = [r[0] for r in run_query(con, missing_sql + " LIMIT %d" % limit, max_seconds=policy.max_seconds)]
        n_missing = run_query(con, "SELECT count(*) FROM (%s)" % missing_sql, max_seconds=policy.max_seconds, many=False)[0]
        n_stale = run_query(con, "SELECT count(*) FROM (%s)" % stale_sql, max_seconds=policy.max_seconds, many=False)[0]
    except sqlite3.OperationalError as e:
        return finding("fts_sync", title, "not run", "interrupted", observation=str(e))
    if n_missing == 0 and n_stale == 0:
        return finding("fts_sync", title, "result limited to this table", "ran",
                       observation="Every row of %s has an entry in %s_docsize, and no entry points to a missing row." % (src, name),
                       interpretation="No sign of drift between the index and its source table.",
                       consequence="This compares row ids only; it does not prove each indexed text is current. The full FTS5 integrity-check needs write access and was not run.",
                       scope="%s vs %s_docsize" % (src, name))
    return finding("fts_sync", title, "candidate index drift", "ran",
                   observation="%d row(s) of %s have no entry in %s_docsize; %d index entr(ies) point to rows no longer in %s." % (n_missing, src, name, n_stale, src),
                   interpretation="Those rows are probably not searchable through %s. Likely cause to confirm: rows written after the index was built, without a sync trigger (sync triggers found: %s)." % (name, ", ".join(fts_info["sync_triggers"]) or "none"),
                   consequence="A question whose evidence sits in those rows gets no hit from this index. 'No result' must not be read as 'does not exist'.",
                   details=["%s = %s" % (rid, m) for m in missing], scope="%s vs %s_docsize" % (src, name))


def check_empty_text(con, db_label, spec, limit, policy):
    t, c, idc = spec.get("table"), spec.get("column"), spec.get("id", "rowid")
    title = "Rows without extracted text in %s.%s.%s" % (db_label, t, c)
    cols = columns_of(con, t)
    if c not in cols:
        return finding("empty_text", title, "skipped", "skipped",
                       observation="Column %r not found in table %r. Nothing guessed." % (c, t))
    extra = spec.get("show")
    show = ', "%s"' % extra if extra in cols else ""
    sql = 'SELECT "%s"%s FROM "%s" WHERE "%s" IS NULL OR trim("%s") = \'\'' % (idc, show, t, c, c)
    try:
        rows = run_query(con, sql + " LIMIT %d" % limit, max_seconds=policy.max_seconds)
        n = run_query(con, "SELECT count(*) FROM (%s)" % sql, max_seconds=policy.max_seconds, many=False)[0]
        total = run_query(con, 'SELECT count(*) FROM "%s"' % t, max_seconds=policy.max_seconds, many=False)[0]
    except sqlite3.OperationalError as e:
        return finding("empty_text", title, "not run", "interrupted", observation=str(e))
    if n == 0:
        return finding("empty_text", title, "result limited to this column", "ran",
                       observation="All %d rows have text in %s." % (total, c))
    return finding("empty_text", title, "extraction unavailable, reason to determine", "ran",
                   observation="%d of %d rows have no text in %s." % (n, total, c),
                   interpretation="The text was not extracted or not stored. The reason (scanned image, unsupported format, failed parse, intentionally skipped) is not visible from the table.",
                   consequence="Anything said only inside these files cannot be found by text search.",
                   details=[" | ".join(str(x) for x in r) for r in rows], scope="%s.%s" % (t, c))


def check_duplicates(con, db_label, spec, limit, policy):
    t, c = spec.get("table"), spec.get("column")
    title = "Repeated %s in %s.%s" % (c, db_label, t)
    if c not in columns_of(con, t):
        return finding("duplicate_keys", title, "skipped", "skipped",
                       observation="Column %r not found in table %r. Nothing guessed." % (c, t))
    sql = ('SELECT "%s", count(*) FROM "%s" WHERE "%s" IS NOT NULL GROUP BY "%s" HAVING count(*) > 1'
           % (c, t, c, c))
    try:
        rows = run_query(con, sql + " LIMIT %d" % limit, max_seconds=policy.max_seconds)
        n = run_query(con, "SELECT count(*), coalesce(sum(n),0) FROM (SELECT count(*) AS n FROM \"%s\" WHERE \"%s\" IS NOT NULL GROUP BY \"%s\" HAVING count(*) > 1)" % (t, c, c), max_seconds=policy.max_seconds, many=False)
    except sqlite3.OperationalError as e:
        return finding("duplicate_keys", title, "not run", "interrupted", observation=str(e))
    if not n[0]:
        return finding("duplicate_keys", title, "result limited to this column", "ran",
                       observation="No value of %s appears more than once." % c)
    return finding("duplicate_keys", title, "potential copies, to interpret by provenance", "ran",
                   observation="%d value(s) of %s appear on more than one row (%d rows in all)." % (n[0], c, n[1]),
                   interpretation="The same message may have been imported twice, for example from two mailboxes. Whether both rows should stay depends on where each came from.",
                   consequence="Copies can fill the top results with one message and push other evidence out of the first k results.",
                   details=["%s (x%d)" % (r[0], r[1]) for r in rows], scope="%s.%s" % (t, c))


def check_orphans(con, db_label, spec, limit, policy):
    ch, cc, pa, pc = spec.get("child"), spec.get("child_column"), spec.get("parent"), spec.get("parent_column")
    title = "%s.%s without a matching %s.%s" % (ch, cc, pa, pc)
    if cc not in columns_of(con, ch) or pc not in columns_of(con, pa):
        return finding("orphans", title, "skipped", "skipped",
                       observation="Mapped columns not found. Nothing guessed.")
    sql = ('SELECT c.rowid, c."%s" FROM "%s" c WHERE c."%s" IS NOT NULL AND NOT EXISTS '
           '(SELECT 1 FROM "%s" p WHERE p."%s" = c."%s")' % (cc, ch, cc, pa, pc, cc))
    try:
        rows = run_query(con, sql + " LIMIT %d" % limit, max_seconds=policy.max_seconds)
        n = run_query(con, "SELECT count(*) FROM (%s)" % sql, max_seconds=policy.max_seconds, many=False)[0]
    except sqlite3.OperationalError as e:
        return finding("orphans", title, "not run", "interrupted", observation=str(e))
    if n == 0:
        return finding("orphans", title, "result limited to these two tables", "ran",
                       observation="Every %s.%s matches a %s row." % (ch, cc, pa))
    return finding("orphans", title, "candidate orphans", "ran",
                   observation="%d row(s) of %s point to a %s that is not in %s." % (n, ch, cc, pa),
                   interpretation="The parent was deleted, never imported, or lives in another database.",
                   consequence="A search that returns such a row cannot show where it came from, so the evidence cannot be traced.",
                   details=["rowid %s -> %s = %s" % (r[0], cc, r[1]) for r in rows], scope="%s.%s" % (ch, cc))


def check_entities(cons, specs, limit, policy):
    title = "Names that may refer to one organisation"
    values, used, skipped = {}, [], []
    for spec in specs:
        con = cons.get(spec.get("db"))
        t, c = spec.get("table"), spec.get("column")
        if con is None or c not in columns_of(con, t):
            skipped.append("%s.%s.%s" % (spec.get("db"), t, c))
            continue
        used.append("%s.%s.%s" % (spec["db"], t, c))
        try:
            rows = run_query(con, 'SELECT "%s", count(*) FROM "%s" WHERE "%s" IS NOT NULL GROUP BY "%s" LIMIT 200000'
                             % (c, t, c, c), max_seconds=policy.max_seconds)
        except sqlite3.OperationalError as e:
            skipped.append("%s.%s.%s (%s)" % (spec["db"], t, c, e))
            continue
        for v, n in rows:
            key = normalise_entity(v)
            if key:
                values.setdefault(key, {}).setdefault(v, []).append("%s.%s (%d)" % (spec["db"], t, n))
    if not used:
        return finding("entity_spellings", title, "skipped", "skipped",
                       observation="No mapped column found: %s. Nothing guessed." % ", ".join(skipped))
    groups = [(k, v) for k, v in values.items() if len(v) > 1]
    groups.sort(key=lambda kv: (-len(kv[1]), kv[0]))
    keys = sorted(values)
    weak = []
    for i, k in enumerate(keys):
        for k2 in keys[i + 1:]:
            if k2.startswith(k + " ") and len(k.split()) >= 2:
                weak.append("%s / %s" % (" | ".join(values[k]), " | ".join(values[k2])))
    details = ["%s" % "  |  ".join("%r in %s" % (raw, ", ".join(w)) for raw, w in v.items()) for k, v in groups[:limit]]
    return finding("entity_spellings", title, "candidate matches, no automatic merge", "ran",
                   observation="%d group(s) of spellings become identical after case, punctuation and legal suffixes (Inc, LLC, Co...) are set aside; %d weaker pair(s) where one name extends the other." % (len(groups), len(weak)),
                   interpretation="Each group may be one organisation written several ways. Nothing here proves it: a shared identifier (tax id, GLN, account number) would.",
                   consequence="A question asked under one spelling misses records filed under the others; totals by organisation can be split.",
                   details=details + ["weaker: " + w for w in weak[:limit]],
                   scope=", ".join(used) + ((" (skipped: %s)" % ", ".join(skipped)) if skipped else ""))


# ---------------------------------------------------------------- bench

def load_adapter(path):
    spec = importlib.util.spec_from_file_location("audit_adapter", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not hasattr(mod, "search"):
        raise SystemExit("Adapter %s has no search(case, k) function." % path)
    return mod


def fts_search(con, src, query, k, policy):
    q = lambda s: s.replace('"', '""')
    loc = src.get("locator_columns", [])
    sel = ", ".join('s."%s"' % q(c) for c in [src["id_column"], src.get("unit_column", src["id_column"])] + loc)
    snip_col = src.get("snippet_column_index", 0)
    sql = ('SELECT %s, bm25("%s") AS score, snippet("%s", %d, \'[\', \']\', \' ... \', 14) '
           'FROM "%s" JOIN "%s" s ON s."%s" = "%s".rowid WHERE "%s" MATCH ? ORDER BY score LIMIT ?'
           % (sel, q(src["fts"]), q(src["fts"]), snip_col, q(src["fts"]), q(src["table"]),
              q(src.get("rowid_column", "rowid")), q(src["fts"]), q(src["fts"])))
    rows = run_query(con, sql, (query, k * 3), max_seconds=policy.max_seconds)
    out, seen = [], set()
    for r in rows:
        rid, unit = r[0], r[1]
        locs = dict(zip(loc, r[2:2 + len(loc)]))
        if unit in seen:
            continue
        seen.add(unit)
        out.append({"id": "%s%s" % (src.get("id_prefix", ""), rid), "unit": str(unit),
                    "locator": locs, "score": round(r[-2], 4), "snippet": r[-1]})
        if len(out) == k:
            break
    return out, sql


def score_case(results, expected, k):
    ids = [r["id"] for r in results[:k]]
    hit = [e for e in expected if e in ids]
    for r in results:
        r["reference"] = r["id"] in expected
    return {"found": hit, "missed": [e for e in expected if e not in ids],
            "coverage": (len(hit), len(expected)),
            "reference_share": (sum(1 for r in results[:k] if r["reference"]), len(results[:k]))}


def run_bench(cases_doc, sources, cons, k, policy, adapter=None, notes=None):
    out = []
    notes = notes or {}
    for case in cases_doc["cases"]:
        if STOP["flag"]:
            break
        res = {key: case.get(key) for key in ("id", "question", "operation", "category", "expected",
                                              "required_elements", "reference_answer", "fts_query",
                                              "query_note", "source")}
        note = notes.get(case["id"], {})
        if case.get("operation") == "calculate":
            src = sources.get(case["source"])
            con = cons.get(src["db"]) if src else None
            if con is None:
                res["status"] = "skipped: source not mapped"
                out.append(res)
                continue
            res["sql"] = case["sql"]
            try:
                row = run_query(con, case["sql"], max_seconds=policy.max_seconds, many=False)
                res["value"] = list(row)
                controls = []
                for ctl in case.get("controls", []):
                    v = run_query(con, ctl["sql"], max_seconds=policy.max_seconds, many=False)
                    controls.append({"name": ctl["name"], "sql": ctl["sql"], "value": list(v),
                                     "expect": ctl.get("expect"),
                                     "passed": (list(v) == ctl["expect"]) if "expect" in ctl else None})
                res["controls"] = controls
                res["matches_reference"] = res["value"] == case.get("reference_value")
                res["reference_value"] = case.get("reference_value")
                res["status"] = "ran"
            except sqlite3.OperationalError as e:
                res["status"] = "error: %s" % e
            out.append(res)
            continue
        src = sources.get(case["source"])
        con = cons.get(src["db"]) if src else None
        if adapter is not None:
            res["path_tested"] = "adapter: %s" % getattr(adapter, "NAME", "custom search()")
            try:
                results = adapter.search(case, k)
            except Exception as e:  # adapter code is the user's own
                res["status"] = "adapter error: %s" % e
                out.append(res)
                continue
        elif con is None:
            res["status"] = "skipped: source not mapped or database not opened"
            out.append(res)
            continue
        else:
            res["path_tested"] = "direct FTS5 query on %s.%s" % (src["db"], src["fts"])
            try:
                results, res["sql"] = fts_search(con, src, case["fts_query"], k, policy)
            except sqlite3.OperationalError as e:
                res["status"] = "query error: %s" % e
                out.append(res)
                continue
        res["results"] = results
        res["score"] = score_case(results, case["expected"], k)
        res["status"] = "ran"
        vq = note.get("validation_query")
        if vq and con is not None and adapter is None:
            try:
                vres, _ = fts_search(con, src, vq, k, policy)
                res["validation"] = {"query": vq, "results": vres,
                                     "score": score_case(vres, case["expected"], k)}
            except sqlite3.OperationalError as e:
                res["validation"] = {"query": vq, "error": str(e)}
        out.append(res)
    return out


# ---------------------------------------------------------------- demo corpus

def build_demo(dbdir):
    dbdir.mkdir(parents=True, exist_ok=True)
    for name in ("docs.db", "mail.db", "catalog.db"):
        for suf in ("", "-wal", "-shm", "-journal"):
            p = dbdir / (name + suf)
            if p.exists():
                p.unlink()
    ex = json.loads((KIT_DIR / "demo_corpus" / "excerpts.json").read_text(encoding="utf-8"))
    con = sqlite3.connect(str(dbdir / "docs.db"))
    con.executescript("""
        CREATE TABLE documents(doc_id TEXT PRIMARY KEY, title TEXT, publisher TEXT, edition TEXT, source_id TEXT);
        CREATE TABLE passages(id INTEGER PRIMARY KEY, pid TEXT UNIQUE, doc_id TEXT REFERENCES documents(doc_id),
                              page INTEGER, section TEXT, heading TEXT, text TEXT);
        CREATE VIRTUAL TABLE passages_fts USING fts5(text, heading, content='passages', content_rowid='id');
        CREATE TRIGGER passages_ai AFTER INSERT ON passages BEGIN
          INSERT INTO passages_fts(rowid, text, heading) VALUES (new.id, new.text, new.heading); END;
        CREATE TRIGGER passages_ad AFTER DELETE ON passages BEGIN
          INSERT INTO passages_fts(passages_fts, rowid, text, heading) VALUES ('delete', old.id, old.text, old.heading); END;
    """)
    for d in ex["documents"]:
        con.execute("INSERT INTO documents VALUES (?,?,?,?,?)",
                    (d["doc_id"], d["title"], d["publisher"], d["edition"], d["source_id"]))
    for p in ex["passages"]:
        con.execute("INSERT INTO passages(pid, doc_id, page, section, heading, text) VALUES (?,?,?,?,?,?)",
                    (p["pid"], p["doc_id"], p["page"], p["section"], p["heading"], p["text"]))
    con.commit()
    con.execute("ANALYZE")
    con.commit()
    con.close()

    mail = json.loads((KIT_DIR / "fixtures_synthetic" / "mail.json").read_text(encoding="utf-8"))
    con = sqlite3.connect(str(dbdir / "mail.db"))
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
        CREATE TABLE emails(id INTEGER PRIMARY KEY, message_id TEXT, mailbox TEXT, sent_at TEXT,
                            sender TEXT, recipients TEXT, subject TEXT, body TEXT);
        CREATE TABLE attachments(id INTEGER PRIMARY KEY, email_id INTEGER, filename TEXT, mime TEXT, extracted_text TEXT);
        CREATE TABLE organizations(id INTEGER PRIMARY KEY, name TEXT, role TEXT);
        CREATE VIRTUAL TABLE emails_fts USING fts5(subject, body, content='emails', content_rowid='id');
    """)
    late = set(mail["defects_injected"]["indexed_before_these_rows"])
    for e in mail["emails"]:
        con.execute("INSERT INTO emails VALUES (?,?,?,?,?,?,?,?)",
                    (e["id"], e["message_id"], e["mailbox"], e["sent_at"], e["from"], e["to"], e["subject"], e["body"]))
    # index built once, then the late rows are added with no sync trigger (defect injected)
    con.execute("INSERT INTO emails_fts(emails_fts) VALUES ('rebuild')")
    con.commit()
    # the "late" rows are then taken out of the index: the state an index is in when
    # rows arrive after it was built and no trigger keeps it in sync (defect injected)
    for e in mail["emails"]:
        if e["id"] in late:
            con.execute("INSERT INTO emails_fts(emails_fts, rowid, subject, body) VALUES ('delete', ?, ?, ?)",
                        (e["id"], e["subject"], e["body"]))
    for a in mail["attachments"]:
        con.execute("INSERT INTO attachments VALUES (?,?,?,?,?)",
                    (a["id"], a["email_id"], a["filename"], a["mime"], a["extracted_text"]))
    for o in mail["organizations"]:
        con.execute("INSERT INTO organizations VALUES (?,?,?)", (o["id"], o["name"], o["role"]))
    con.commit()
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    for suf in ("-wal", "-shm"):
        p = dbdir / ("mail.db" + suf)
        if p.exists():
            p.unlink()

    cat = json.loads((KIT_DIR / "demo_corpus" / "catalog_usda.json").read_text(encoding="utf-8"))
    con = sqlite3.connect(str(dbdir / "catalog.db"))
    con.executescript("""
        CREATE TABLE products(fdc_id INTEGER PRIMARY KEY, gtin_upc TEXT, brand_owner TEXT, brand_name TEXT,
                              description TEXT, food_category TEXT, published_date TEXT, modified_date TEXT,
                              market_country TEXT);
        CREATE TABLE search_hits(query TEXT, rank INTEGER, fdc_id INTEGER);
        CREATE INDEX products_owner ON products(brand_owner);
    """)
    for p in cat["products"]:
        con.execute("INSERT INTO products VALUES (?,?,?,?,?,?,?,?,?)",
                    (p["fdc_id"], p["gtin_upc"], p["brand_owner"], p["brand_name"], p["description"],
                     p["food_category"], p["published_date"], p["modified_date"], p["market_country"]))
    con.executemany("INSERT INTO search_hits VALUES (?,?,?)",
                    [(h["query"], h["rank"], h["fdc_id"]) for h in cat["search_hits"]])
    con.commit()
    con.execute("ANALYZE")
    con.commit()
    con.close()
    return {"docs": dbdir / "docs.db", "mail": dbdir / "mail.db", "catalog": dbdir / "catalog.db"}


def demo_mapping(paths):
    return {
        "databases": {k: str(v) for k, v in paths.items()},
        "empty_text": [{"db": "mail", "table": "attachments", "column": "extracted_text", "id": "id", "show": "filename"}],
        "duplicate_keys": [{"db": "mail", "table": "emails", "column": "message_id"}],
        "orphans": [{"db": "mail", "child": "attachments", "child_column": "email_id",
                     "parent": "emails", "parent_column": "id"}],
        "entity_spellings": [{"db": "catalog", "table": "products", "column": "brand_owner"},
                             {"db": "mail", "table": "organizations", "column": "name"},
                             {"db": "mail", "table": "emails", "column": "sender_org"}],
        "bench": {
            "cases": str(KIT_DIR / "bench" / "cases.json"),
            "notes": str(KIT_DIR / "bench" / "audit_notes.json"),
            "sources": {
                "documents": {"db": "docs", "fts": "passages_fts", "table": "passages", "rowid_column": "id",
                              "id_column": "pid", "unit_column": "pid",
                              "locator_columns": ["doc_id", "page", "section", "heading"]},
                "mail": {"db": "mail", "fts": "emails_fts", "table": "emails", "rowid_column": "id",
                         "id_column": "id", "id_prefix": "mail:", "unit_column": "message_id",
                         "snippet_column_index": 1,
                         "locator_columns": ["mailbox", "message_id", "sent_at", "subject"]},
                "catalog": {"db": "catalog"},
            },
        },
    }


# ---------------------------------------------------------------- the run

def resolve_paths(mapping, base):
    dbs = {}
    for label, p in (mapping.get("databases") or {}).items():
        pp = Path(p)
        dbs[label] = (pp if pp.is_absolute() else (base / pp)).resolve()
    return dbs


def display_path(p, demo_root=None):
    p = Path(p)
    if demo_root is not None:
        try:
            return p.resolve().relative_to(demo_root).as_posix()
        except ValueError:
            pass
    return str(p)


def audit(dbs, out, policy, args, mapping=None, claude_targets=(), demo_root=None, full_hash=False,
          command="inventory"):
    env = environment()
    started = _dt.datetime.now().astimezone()
    out.mkdir(parents=True, exist_ok=True)
    out_resolved = out.resolve()
    for label, p in dbs.items():
        if p.parent == out_resolved:
            raise SystemExit("The output folder must not be the folder that holds %s. Choose another --out." % p.name)
    dirs = sorted({p.parent for p in dbs.values()})
    before_dirs = {d: list_dir(d, skip=out_resolved) for d in dirs}
    before_fp = {label: fingerprint(p, full=full_hash) for label, p in dbs.items()}

    db_entries, cons = [], {}
    try:
        for label, p in dbs.items():
            say("  reading %s" % p.name)
            entry, con = inventory_db(label, p, policy, exact=getattr(args, "exact", False))
            entry["path"] = display_path(p, demo_root)
            db_entries.append(entry)
            if con is not None:
                cons[label] = con
        checks, bench = [], None
        limit = getattr(args, "limit", 10)
        if mapping is not None:
            fts_by_db = {e["label"]: e.get("fts", []) for e in db_entries}
            for label, con in cons.items():
                for f in fts_by_db.get(label, []):
                    checks.append(check_fts_sync(con, label, f, limit, policy))
            for spec in mapping.get("empty_text", []):
                con = cons.get(spec.get("db"))
                if con is not None:
                    checks.append(check_empty_text(con, spec["db"], spec, limit, policy))
            for spec in mapping.get("duplicate_keys", []):
                con = cons.get(spec.get("db"))
                if con is not None:
                    checks.append(check_duplicates(con, spec["db"], spec, limit, policy))
            for spec in mapping.get("orphans", []):
                con = cons.get(spec.get("db"))
                if con is not None:
                    checks.append(check_orphans(con, spec["db"], spec, limit, policy))
            if mapping.get("entity_spellings"):
                checks.append(check_entities(cons, mapping["entity_spellings"], limit, policy))
            b = mapping.get("bench")
            if b:
                cases_doc = json.loads(Path(b["cases"]).read_text(encoding="utf-8"))
                notes = {}
                if b.get("notes") and Path(b["notes"]).is_file():
                    notes = json.loads(Path(b["notes"]).read_text(encoding="utf-8"))
                adapter = load_adapter(args.adapter) if getattr(args, "adapter", None) else None
                k = getattr(args, "k", 5)
                bench = {
                    "k": k,
                    "unit": cases_doc.get("unit", "passage"),
                    "frozen_at": cases_doc.get("frozen_at"),
                    "levels": cases_doc.get("levels"),
                    "cases": run_bench(cases_doc, b["sources"], cons, k, policy, adapter, notes.get("cases")),
                    "notes": notes,
                }
                passages = {}
                if "docs" in cons:
                    for row in run_query(cons["docs"], "SELECT p.pid, p.doc_id, d.title, d.edition, p.page, p.section, p.heading, p.text FROM passages p JOIN documents d USING(doc_id)"):
                        passages[row[0]] = dict(zip(("pid", "doc_id", "title", "edition", "page", "section", "heading", "text"), row))
                if "mail" in cons:
                    for row in run_query(cons["mail"], "SELECT id, message_id, mailbox, sent_at, sender, subject, body FROM emails"):
                        passages["mail:%s" % row[0]] = dict(zip(("id", "message_id", "mailbox", "sent_at", "sender", "subject", "text"), row), synthetic=True)
                bench["passages"] = passages
    finally:
        for con in cons.values():
            con.close()

    after_fp = {label: fingerprint(p, full=full_hash) for label, p in dbs.items()}
    files = []
    for e in db_entries:
        b, a = before_fp[e["label"]], after_fp[e["label"]]
        files.append({"label": e["label"], "file": e["file"], "open_mode": e["open_mode"], "open_note": e["open_note"],
                      "before": b, "after": a, "unchanged": a == b})
    directories = []
    for d in dirs:
        dd = diff_dir(before_dirs[d], list_dir(d, skip=out_resolved))
        dd["folder"] = display_path(d, demo_root)
        directories.append(dd)
    mcp = mcp_inventory(claude_targets) if claude_targets else None
    finished = _dt.datetime.now().astimezone()
    untouched = all(f["unchanged"] for f in files) and not any(
        d["created"] or d["removed"] or d["changed"] for d in directories)
    results = {
        "kit": {"name": "retrieval-audit-kit", "version": KIT_VERSION, "file": "audit.py",
                "sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), **env},
        "run": {"command": command, "started": started.isoformat(timespec="seconds"),
                "finished": finished.isoformat(timespec="seconds"),
                "seconds": round((finished - started).total_seconds(), 2),
                "interrupted": STOP["flag"]},
        "source_files": files,
        "directories": directories,
        "source_files_untouched": untouched,
        "guarantee": [
            "No changes to source files." if untouched else "A change was seen next to the source files: see the folder comparison.",
            "Report written to a separate local folder.",
            "No network calls in this mode: audit.py imports no network module.",
        ],
        "inventory": {"databases": db_entries, "candidate_relations": candidate_relations(db_entries)},
        "mcp": mcp,
        "checks": checks,
        "bench": bench,
        "not_run": [
            "FTS5 integrity-check and rebuild: they need write access.",
            "Exact row counts (use --exact), full-file hashes of large files, sorting of every duplicate.",
            "Any MCP server or tool: the configuration is read as text, nothing is started.",
            "Any language model, local or remote.",
        ],
    }
    (out / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False, default=str), encoding="utf-8")
    (out / "report.html").write_text(render_report(results), encoding="utf-8")
    return results


# ---------------------------------------------------------------- report (self-contained HTML)

def esc(x):
    return html.escape("" if x is None else str(x))


def render_report(r):
    b = r.get("bench") or {}
    parts = []
    add = parts.append
    add("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta name='robots' content='noindex'><title>Retrieval audit report</title><style>%s</style></head><body><main>" % REPORT_CSS)
    add("<header><p class='kicker'>Retrieval audit report, recorded run</p><h1>What the search finds, and what it misses</h1>"
        "<p class='meta'>Run %s, %s s, kit %s (audit.py sha256 %s...), Python %s, SQLite %s, FTS5 %s.</p></header>"
        % (esc(r["run"]["started"]), esc(r["run"]["seconds"]), esc(r["kit"]["version"]), esc(r["kit"]["sha256"][:12]),
           esc(r["kit"]["python"]), esc(r["kit"]["sqlite_version"]), "available" if r["kit"]["fts5"] else "missing"))
    add("<section><h2>Guarantee, as tested in this run</h2><ul>%s</ul></section>" % "".join("<li>%s</li>" % esc(g) for g in r["guarantee"]))
    if b:
        add("<section><h2>Question bench</h2><p>Unit: %s. k = %s. Reference answers frozen %s, before the first run. "
            "Retrieval is measured; justification and answers are reviewed by hand or marked not evaluated.</p>"
            % (esc(b["unit"]), esc(b["k"]), esc(b.get("frozen_at"))))
        add("<table><thead><tr><th>Case</th><th>Question</th><th>Operation</th><th>Query run</th><th>Reference evidence in top %s</th></tr></thead><tbody>" % esc(b["k"]))
        for c in b["cases"]:
            if c.get("operation") == "calculate":
                cov = "value %s, reference %s" % (esc(c.get("value")), esc(c.get("reference_value")))
                q = "<code>%s</code>" % esc(c.get("sql"))
            else:
                s = c.get("score") or {}
                cov = "%d of %d" % tuple(s["coverage"]) if s else esc(c.get("status"))
                q = "<code>%s</code>" % esc(c.get("fts_query"))
            add("<tr><td>%s</td><td>%s</td><td>%s, %s</td><td>%s</td><td>%s</td></tr>"
                % (esc(c["id"]), esc(c["question"]), esc(c.get("operation")), esc(c.get("category")), q, cov))
        add("</tbody></table>")
        for c in b["cases"]:
            if not c.get("results"):
                continue
            add("<details><summary>%s: ranked results</summary><ol>" % esc(c["id"]))
            for res in c["results"]:
                add("<li><strong>%s</strong>%s %s<br><span class='snip'>%s</span></li>"
                    % (esc(res["id"]), " (reference)" if res.get("reference") else "", esc(res["locator"]), esc(res["snippet"])))
            add("</ol>")
            if c.get("validation"):
                v = c["validation"]
                add("<p>Validation query <code>%s</code>: %s of %s reference passages in top %s.</p>"
                    % (esc(v["query"]), v.get("score", {}).get("coverage", ["?", "?"])[0], v.get("score", {}).get("coverage", ["?", "?"])[1], esc(b["k"])))
            add("</details>")
        add("</section>")
    if r.get("checks"):
        add("<section><h2>Checks run where the schema allows</h2>")
        for f in r["checks"]:
            add("<article class='finding'><h3>%s <span class='label'>%s</span></h3>" % (esc(f["title"]), esc(f["label"])))
            for k in ("observation", "interpretation", "consequence"):
                if f.get(k):
                    add("<p><b>%s.</b> %s</p>" % (k.capitalize(), esc(f[k])))
            if f.get("details"):
                add("<ul class='small'>%s</ul>" % "".join("<li>%s</li>" % esc(d) for d in f["details"]))
            add("</article>")
        add("</section>")
    add("<section><h2>Inventory</h2>")
    for db in r["inventory"]["databases"]:
        h = db.get("header", {})
        add("<h3>%s <span class='label'>%s</span></h3><p class='small'>%s journal, page size %s, %s pages. %s</p>"
            % (esc(db["file"]), esc(db["open_mode"]), esc(h.get("journal")), esc(h.get("page_size")), esc(h.get("page_count")), esc(db["open_note"])))
        if db.get("tables"):
            add("<table><thead><tr><th>Table</th><th>Columns</th><th>Rows</th><th>Indexes</th></tr></thead><tbody>")
            for t in db["tables"]:
                add("<tr><td>%s</td><td>%s</td><td>%s<br><span class='small'>%s</span></td><td>%s</td></tr>"
                    % (esc(t["name"]), esc(", ".join(c["name"] for c in t["columns"])), esc(t["rows"]["value"] if t["rows"]["value"] is not None else "unknown"),
                       esc(t["rows"]["source"]), esc(", ".join(t["indexes"]) or "none")))
            add("</tbody></table>")
        for f in db.get("fts", []):
            add("<p class='small'>Full-text index <b>%s</b> (%s): columns %s; %s; tokenizer %s; sync triggers: %s.</p>"
                % (esc(f["name"]), esc(f["module"]), esc(", ".join(f["columns"])), esc(f["mode"]), esc(f["tokenizer"]), esc(", ".join(f["sync_triggers"]) or "none")))
        if "vectors" in db:
            add("<p class='small'>Vector index or embedding column: %s.</p>" % ("found: " + esc("; ".join(v["evidence"] for v in db["vectors"]["items"])) if db["vectors"]["found"] else "not found"))
    rels = r["inventory"].get("candidate_relations") or []
    if rels:
        add("<h3>Relations</h3><ul class='small'>%s</ul>" % "".join("<li>%s: %s (%s)</li>" % (esc(x["column"]), esc(", ".join(x["where"])), esc(x["label"])) for x in rels))
    add("</section>")
    m = r.get("mcp")
    if m:
        add("<section><h2>Claude and MCP configuration, read as text</h2><p class='small'>Files read: %s. %s</p>" % (esc(", ".join(m["files_read"])), esc(m["secrets"])))
        add("<h3>Configured servers</h3><ul>%s</ul>" % "".join(
            "<li><b>%s</b> (%s): <code>%s %s</code>%s</li>" % (esc(s["name"]), esc(s["transport"]), esc(s["command"] or s.get("url")), esc(" ".join(s["args"])),
                                                         (" env: " + esc(", ".join("%s=%s" % kv for kv in s["env"].items()))) if s["env"] else "") for s in m["configured"]) or "<li>none</li>")
        add("<h3>Declared tools</h3><ul>%s</ul>" % ("".join("<li><code>%s</code></li>" % esc(t) for t in m["declared"]) or "<li>none</li>"))
        add("<h3>Permissions configured</h3><ul>%s</ul>" % ("".join("<li>%s: <code>%s</code></li>" % (esc(p["kind"]), esc(p["rule"])) for p in m["permissions_configured"]) or "<li>none</li>"))
        add("<h3>Skills</h3><ul>%s</ul>" % ("".join("<li><b>%s</b>: %s (tools: %s)</li>" % (esc(s["name"]), esc(s["description"]), esc(s["allowed_tools"])) for s in m["skills"]) or "<li>none</li>"))
        add("<h3>Behaviour verified</h3><p>None: this mode starts no server.</p><h3>Not examined</h3><ul>%s</ul></section>" % "".join("<li>%s</li>" % esc(x) for x in m["not_examined"]))
    add("<section><h2>Source files before and after</h2><table><thead><tr><th>File</th><th>Opened</th><th>Size</th><th>SHA-256 (%s)</th><th>Unchanged</th></tr></thead><tbody>" % esc(r["source_files"][0]["before"]["hash_scope"] if r["source_files"] else ""))
    for f in r["source_files"]:
        add("<tr><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>" % (esc(f["file"]), esc(f["open_mode"]), esc(f["before"]["size"]), esc(f["before"]["sha256"][:16]), "yes" if f["unchanged"] else "NO"))
    add("</tbody></table>")
    for d in r["directories"]:
        add("<p class='small'>Folder %s: %d file(s) created, %d removed, %d changed next to the databases.</p>" % (esc(d["folder"]), len(d["created"]), len(d["removed"]), len(d["changed"])))
    add("<h2>Not run</h2><ul>%s</ul>" % "".join("<li>%s</li>" % esc(x) for x in r["not_run"]))
    add("</section></main></body></html>")
    return "".join(parts)


REPORT_CSS = """
:root{--ink:#1d2430;--paper:#fbfaf6;--rule:#d9d4c7;--mark:#f6e58d}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);font:16px/1.55 Georgia,'Times New Roman',serif}
main{max-width:980px;margin:0 auto;padding:40px 28px 80px}h1{font:700 34px/1.15 system-ui,-apple-system,'Segoe UI',sans-serif;margin:.2em 0}
h2{font:700 21px/1.3 system-ui,-apple-system,'Segoe UI',sans-serif;border-top:2px solid var(--ink);padding-top:10px;margin-top:42px}
h3{font:600 16px/1.35 system-ui,-apple-system,'Segoe UI',sans-serif;margin:22px 0 6px}
.kicker{font:600 13px system-ui,sans-serif;margin:0}.meta,.small{font-size:13.5px;color:#4a5160}
table{border-collapse:collapse;width:100%;font:13.5px/1.4 system-ui,-apple-system,'Segoe UI',sans-serif}
th,td{border-bottom:1px solid var(--rule);text-align:left;vertical-align:top;padding:6px 8px}
tbody tr:nth-child(odd){background:#eef3ea}code{font:12.5px/1.4 Consolas,Menlo,monospace;word-break:break-word}
.label{font:600 11.5px system-ui,sans-serif;border:1px solid var(--ink);padding:1px 6px;border-radius:2px;margin-left:6px;white-space:nowrap}
.finding{border-left:3px solid var(--ink);padding:2px 0 2px 14px;margin:18px 0}.snip{font-size:13.5px;color:#3b4250}
details{margin:8px 0}summary{cursor:pointer;font:600 14px system-ui,sans-serif}
@media print{body{background:#fff}details{display:block}details>*{display:block}h2{break-after:avoid}table{break-inside:auto}tr{break-inside:avoid}}
"""


# ---------------------------------------------------------------- CLI

def plan(dbs, policy, mapping, claude_targets, out):
    say("Plan only: nothing below has been opened.\n")
    say("Output folder: %s" % out)
    for label, p in dbs.items():
        st = "exists, %d bytes" % p.stat().st_size if p.exists() else "NOT FOUND"
        say("Database %-10s %s (%s)" % (label, p, st))
        sidecars = [s for s in ("-wal", "-shm", "-journal") if Path(str(p) + s).exists()]
        say("  would read the first 100 bytes, then open it with mode=ro and PRAGMA query_only"
            + ("; sidecar files present: %s" % ", ".join(sidecars) if sidecars else ""))
        say("  a WAL file without -wal/-shm is not opened unless --ingestion-stopped or --wal-sidecars-ok")
    if mapping:
        say("\nChecks from the mapping: %s" % ", ".join(k for k in ("empty_text", "duplicate_keys", "orphans", "entity_spellings", "bench") if mapping.get(k)))
        say("  FTS5 coverage is measured for every external-content FTS5 table found")
    for t in claude_targets:
        say("\nClaude/MCP files that would be read as text:")
        for f in config_files(t):
            say("  %s" % f)
    say("\nNo network call, no server started, no model called.")


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog="audit.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--out", default="audit-out", help="folder for results.json and report.html (default: audit-out)")
        p.add_argument("--plan", action="store_true", help="print what would be opened, then stop")
        p.add_argument("--limit", type=int, default=10, help="examples kept per finding (default 10)")
        p.add_argument("--max-seconds", type=float, default=20.0, help="time budget per query (default 20)")
        p.add_argument("--ingestion-stopped", action="store_true", help="nothing writes to these files during the run: allows immutable=1 for WAL files without -wal/-shm")
        p.add_argument("--wal-sidecars-ok", action="store_true", help="accept that opening a WAL file creates its -wal and -shm files")
        p.add_argument("--claude-config", action="append", default=[], metavar="PATH", help="project folder or config file to read as text (repeatable)")
        p.add_argument("--exact", action="store_true", help="count rows exactly instead of using sqlite_stat1")

    p_demo = sub.add_parser("demo", help="build the public demo corpus and audit it")
    common(p_demo)
    p_demo.add_argument("--k", type=int, default=5)
    p_inv = sub.add_parser("inventory", help="describe chosen SQLite files")
    common(p_inv)
    p_inv.add_argument("--db", action="append", default=[], metavar="PATH", help="a SQLite file (repeatable)")
    p_inv.add_argument("--root", help="folder to scan for .db/.sqlite files; backups excluded")
    p_inv.add_argument("--exclude", action="append", default=list(DEFAULT_EXCLUDES), metavar="PATTERN")
    p_chk = sub.add_parser("checks", help="run mapped checks and the question bench")
    common(p_chk)
    p_chk.add_argument("--mapping", required=True, help="JSON file naming databases, tables and columns")
    p_chk.add_argument("--k", type=int, default=5)
    p_chk.add_argument("--adapter", help="Python file with search(case, k) to test your own search path")
    args = ap.parse_args(argv)

    signal.signal(signal.SIGINT, _on_sigint)
    env = environment()
    policy = Policy(args.wal_sidecars_ok, args.ingestion_stopped, args.max_seconds)
    out = Path(args.out)
    claude = [Path(c) for c in args.claude_config]
    for c in claude:
        if not c.exists():
            ap.error("--claude-config %s does not exist" % c)

    if args.cmd == "demo":
        require_fts5(env)
        out_abs = out.resolve()
        if args.plan:
            say("Plan only: the demo would build docs.db, mail.db and catalog.db in %s, then audit them read-only." % (out_abs / "demo_dbs"))
            say("It reads demo_corpus/, fixtures_synthetic/ and bench/ from %s. No network call." % KIT_DIR)
            return 0
        say("Building the demo databases in %s" % (out_abs / "demo_dbs"))
        paths = build_demo(out_abs / "demo_dbs")
        mapping = demo_mapping(paths)
        policy.ingestion_stopped = True  # the demo files were just built and closed by this process
        res = audit(paths, out_abs / "report", policy, args, mapping=mapping,
                    claude_targets=claude or [KIT_DIR / "fixtures_synthetic" / "claude_project"],
                    demo_root=out_abs, full_hash=True, command="demo")
    elif args.cmd == "inventory":
        dbs = {}
        for d in args.db:
            p = Path(d).expanduser()
            if not p.exists():
                ap.error("--db %s does not exist" % d)
            dbs[p.stem if p.stem not in dbs else p.name] = p.resolve()
        if args.root:
            found, skipped = find_dbs(Path(args.root).expanduser(), args.exclude)
            for p in found:
                dbs.setdefault(p.stem if p.stem not in dbs else str(p), p)
            if skipped:
                say("Excluded by pattern: %d item(s)" % len(skipped))
        if not dbs and not claude:
            ap.error("give --db PATH (repeatable), --root FOLDER or --claude-config PATH")
        if args.plan:
            plan(dbs, policy, None, claude, out.resolve())
            return 0
        res = audit(dbs, out.resolve(), policy, args, claude_targets=claude, command="inventory")
    else:
        require_fts5(env)
        mp = Path(args.mapping)
        if not mp.is_file():
            ap.error("--mapping %s not found" % mp)
        mapping = json.loads(mp.read_text(encoding="utf-8"))
        dbs = resolve_paths(mapping, mp.parent.resolve())
        missing = [str(p) for p in dbs.values() if not p.exists()]
        if missing:
            ap.error("mapped database not found: %s" % ", ".join(missing))
        b = mapping.get("bench")
        if b:
            for key in ("cases", "notes"):
                if b.get(key) and not Path(b[key]).is_absolute():
                    b[key] = str((mp.parent / b[key]).resolve())
            if not b.get("cases") or not Path(b["cases"]).is_file():
                ap.error("bench.cases file not found: %s" % b.get("cases"))
        if args.plan:
            plan(dbs, policy, mapping, claude, out.resolve())
            return 0
        res = audit(dbs, out.resolve(), policy, args, mapping=mapping, claude_targets=claude, command="checks")

    say("\nGuarantee, as tested in this run:")
    for g in res["guarantee"]:
        say("  " + g)
    skipped = [f for f in res["source_files"] if f["open_mode"] == "skipped"]
    for f in skipped:
        say("  Not opened: %s. %s" % (f["file"], f["open_note"]))
    rep = (out.resolve() / "report" if args.cmd == "demo" else out.resolve()) / "report.html"
    say("\nReport: %s" % rep)
    if res["run"]["interrupted"]:
        say("Run interrupted: the report covers what finished.")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
