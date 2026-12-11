"""Regression tests for the defects found in the review of 11 December 2026.

Each test reproduces one defect. Run: python -m unittest discover -s tests -v
"""
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT))
import audit  # noqa: E402


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = audit.main(argv)
    return code, buf.getvalue()


def make_db(path, wal, rows=3):
    con = sqlite3.connect(str(path))
    if wal:
        con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
        CREATE TABLE docs(id INTEGER PRIMARY KEY, body TEXT);
        CREATE VIRTUAL TABLE docs_fts USING fts5(body, content='docs', content_rowid='id');
    """)
    con.executemany("INSERT INTO docs(body) VALUES (?)", [("text %d" % i,) for i in range(rows)])
    con.execute("INSERT INTO docs_fts(docs_fts) VALUES ('rebuild')")
    con.commit()
    if wal:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    for suf in ("-wal", "-shm"):
        p = Path(str(path) + suf)
        if p.exists():
            p.unlink()


def results(out):
    return json.loads((Path(out) / "results.json").read_text(encoding="utf-8"))


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.src = self.dir / "src"
        self.src.mkdir()
        self.out = self.dir / "out"
        self._inv = audit.inventory_db
        audit.STOP["flag"] = False

    def tearDown(self):
        audit.inventory_db = self._inv
        audit.STOP["flag"] = False
        try:
            self.tmp.cleanup()
        except OSError:
            pass

    def after_inventory(self, action):
        """Run action() right after the kit has read the first database."""
        original = self._inv

        def wrapped(*a, **kw):
            r = original(*a, **kw)
            action()
            return r
        audit.inventory_db = wrapped


class WalAndUnchanged(Base):
    def test_live_writer_change_is_not_blamed_on_the_kit(self):
        # A writer keeps the WAL database open and commits while the kit reads it.
        db = self.src / "b.db"
        make_db(db, wal=True)
        writer = sqlite3.connect(str(db))
        writer.execute("INSERT INTO docs(body) VALUES ('before the run')")
        writer.commit()
        try:
            def write():
                writer.execute("INSERT INTO docs(body) VALUES ('during the run')")
                writer.commit()
            self.after_inventory(write)
            run(["inventory", "--db", str(db), "--out", str(self.out)])
        finally:
            writer.close()
        r = results(self.out)
        self.assertNotIn("A change was seen", " ".join(r["guarantee"]))
        side = [c for c in r["changes"] if c["file"] == "b.db-wal"]
        self.assertTrue(side and side[0]["existed_before"], r["changes"])
        self.assertIn("another process", side[0]["explanation"])
        report = (self.out / "report.html").read_text(encoding="utf-8")
        self.assertNotIn(">NO<", report)

    def test_shm_byte_change_with_same_size_and_date_is_seen(self):
        db = self.src / "b.db"
        make_db(db, wal=True)
        writer = sqlite3.connect(str(db))
        writer.execute("INSERT INTO docs(body) VALUES ('x')")
        writer.commit()
        shm = Path(str(db) + "-shm")
        try:
            def flip():
                st = os.stat(shm)
                with open(shm, "r+b") as fh:
                    fh.seek(st.st_size - 1)
                    b = fh.read(1)
                    fh.seek(st.st_size - 1)
                    fh.write(bytes([(b[0] + 1) % 256]))
                os.utime(shm, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.after_inventory(flip)
            run(["inventory", "--db", str(db), "--out", str(self.out)])
        finally:
            writer.close()
        r = results(self.out)
        self.assertFalse(r["source_files_untouched"])
        self.assertIn("b.db-shm", [c["file"] for c in r["changes"]])

    def test_wal_without_shm_is_refused_even_with_ingestion_stopped(self):
        # Committed rows still in the -wal file, no -shm (a copy, or a crash).
        live = self.dir / "live"
        live.mkdir()
        db = live / "c.db"
        make_db(db, wal=True)
        writer = sqlite3.connect(str(db))
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.executemany("INSERT INTO docs(body) VALUES (?)", [("w%d" % i,) for i in range(3000)])
        writer.commit()
        shutil.copy(db, self.src / "c.db")
        shutil.copy(str(db) + "-wal", str(self.src / "c.db") + "-wal")
        writer.close()
        copy = self.src / "c.db"
        self.assertFalse(Path(str(copy) + "-shm").exists())
        run(["inventory", "--db", str(copy), "--out", str(self.out), "--ingestion-stopped", "--exact"])
        r = results(self.out)
        f = r["source_files"][0]
        self.assertEqual(f["open_mode"], "skipped", f)
        self.assertIn("-wal", f["open_note"])
        # with --wal-sidecars-ok it is read through the WAL, all rows seen
        out2 = self.dir / "out2"
        run(["inventory", "--db", str(copy), "--out", str(out2), "--wal-sidecars-ok", "--exact"])
        r2 = results(out2)
        self.assertEqual(r2["inventory"]["databases"][0]["tables"][0]["rows"]["value"], 3003)


class Robustness(Base):
    def test_locked_database_gives_a_report(self):
        db = self.src / "locked.db"
        make_db(db, wal=False)
        holder = sqlite3.connect(str(db))
        holder.execute("BEGIN EXCLUSIVE")
        try:
            code, out = run(["inventory", "--db", str(db), "--out", str(self.out)])
        finally:
            holder.rollback()
            holder.close()
        r = results(self.out)
        e = r["inventory"]["databases"][0]
        self.assertEqual(e["open_mode"], "not read")
        self.assertIn("locked", e["open_note"])

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "POSIX permissions")
    def test_unreadable_file_gives_a_report(self):
        db = self.src / "secret.db"
        make_db(db, wal=False)
        os.chmod(db, 0)
        try:
            code, out = run(["inventory", "--db", str(db), "--out", str(self.out)])
        finally:
            os.chmod(db, 0o644)
        r = results(self.out)
        e = r["inventory"]["databases"][0]
        self.assertEqual(e["open_mode"], "not opened")
        self.assertIn("ermission", e["open_note"])

    def test_stop_after_first_database_writes_a_report(self):
        a, b = self.src / "a.db", self.src / "b.db"
        make_db(a, wal=False)
        make_db(b, wal=False)
        con = sqlite3.connect(str(b))
        con.executescript("".join("CREATE TABLE t%d(x);" % i for i in range(3000)))
        con.close()

        def stop():
            audit.STOP["flag"] = True
        self.after_inventory(stop)
        code, out = run(["inventory", "--db", str(a), "--db", str(b), "--out", str(self.out)])
        self.assertEqual(code, 130)
        r = results(self.out)
        self.assertTrue(r["run"]["interrupted"])
        self.assertEqual([d["open_mode"] for d in r["inventory"]["databases"]][1], "not read")

    def test_one_snapshot_per_wal_database(self):
        db = self.src / "w.db"
        make_db(db, wal=True)
        writer = sqlite3.connect(str(db))
        writer.execute("INSERT INTO docs_fts(docs_fts) VALUES ('rebuild')")
        writer.commit()
        mp = self.dir / "m.json"
        mp.write_text(json.dumps({"databases": {"w": str(db)}}), encoding="utf-8")
        try:
            def write():  # a row the index does not have, committed mid-run
                writer.execute("INSERT INTO docs(body) VALUES ('mid-run')")
                writer.commit()
            self.after_inventory(write)
            run(["checks", "--mapping", str(mp), "--out", str(self.out)])
        finally:
            writer.close()
        r = results(self.out)
        f = [c for c in r["checks"] if c["id"] == "fts_sync"][0]
        self.assertNotEqual(f["label"], "candidate index drift", f)
        self.assertEqual(r["inventory"]["databases"][0]["snapshot"], "one read transaction for every query")


class NoNetwork(unittest.TestCase):
    def test_no_socket_no_process_no_network_import(self):
        child = r'''
import json, sys
bad = []
NET = {"socket", "_socket", "ssl", "_ssl", "http.client", "urllib.request"}
def hook(ev, args):
    if ev.startswith("socket.") or ev in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.spawn", "os.exec", "os.startfile"):
        bad.append(ev)
    elif ev == "import" and args[0] in NET:
        bad.append("import " + args[0])
sys.addaudithook(hook)
sys.path.insert(0, sys.argv[1])
import audit
import io, contextlib
with contextlib.redirect_stdout(io.StringIO()):
    audit.main(["demo", "--out", sys.argv[2]])
print(json.dumps(sorted(set(bad))))
'''
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.run([sys.executable, "-I", "-c", child, str(KIT), tmp],
                               capture_output=True, text=True, timeout=300)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(json.loads(p.stdout.strip().splitlines()[-1]), [])


class Bounded(Base):
    def _mail_db(self, path, n):
        con = sqlite3.connect(str(path))
        con.executescript("""
            CREATE TABLE emails(id INTEGER PRIMARY KEY, message_id TEXT, sender TEXT, body TEXT);
            CREATE TABLE attachments(id INTEGER PRIMARY KEY, email_id INTEGER, extracted_text TEXT);
        """)
        con.executemany("INSERT INTO emails VALUES (?,?,?,?)",
                        [(i, "<m%d@x>" % (i % (n - 5)), "Org %d Inc" % (i % 50), "secret body %d" % i) for i in range(1, n + 1)])
        con.executemany("INSERT INTO attachments VALUES (?,?,?)",
                        [(i, i + (n if i % 7 == 0 else 0), "" if i % 3 == 0 else "t") for i in range(1, n + 1)])
        con.commit()
        con.close()

    def test_checks_runs_no_unbounded_count(self):
        db = self.src / "mail.db"
        self._mail_db(db, 3000)
        mp = self.dir / "m.json"
        mp.write_text(json.dumps({
            "databases": {"mail": str(db)},
            "empty_text": [{"db": "mail", "table": "attachments", "column": "extracted_text", "id": "id"}],
            "duplicate_keys": [{"db": "mail", "table": "emails", "column": "message_id"}],
            "orphans": [{"db": "mail", "child": "attachments", "child_column": "email_id", "parent": "emails", "parent_column": "id"}],
            "entity_spellings": [{"db": "mail", "table": "emails", "column": "sender"}],
        }), encoding="utf-8")
        seen = []
        original = audit.run_query

        def spy(con, sql, *a, **kw):
            seen.append(sql)
            return original(con, sql, *a, **kw)
        audit.run_query = spy
        try:
            run(["checks", "--mapping", str(mp), "--out", str(self.out), "--scan-rows", "1000"])
        finally:
            audit.run_query = original
        unbounded = [s for s in seen if re.search(r"count\(|GROUP BY", s) and "LIMIT" not in s]
        self.assertEqual(unbounded, [])
        r = results(self.out)
        f = [c for c in r["checks"] if c["id"] == "empty_text"][0]
        self.assertIn("first 1000 rows", f["scope"])

    def test_checks_does_not_export_every_email(self):
        db = self.src / "mail.db"
        self._mail_db(db, 100)
        cases = self.dir / "cases.json"
        cases.write_text(json.dumps({"cases": []}), encoding="utf-8")
        mp = self.dir / "m.json"
        mp.write_text(json.dumps({"databases": {"mail": str(db)},
                                  "bench": {"cases": str(cases), "sources": {}}}), encoding="utf-8")
        run(["checks", "--mapping", str(mp), "--out", str(self.out), "--limit", "1", "--k", "1"])
        text = (self.out / "results.json").read_text(encoding="utf-8")
        self.assertNotIn("secret body", text)

    def test_entity_pairs_scale(self):
        names = ["Company %05d Foods" % i for i in range(8000)]
        cons = {"m": sqlite3.connect(":memory:")}
        cons["m"].execute("CREATE TABLE o(name TEXT)")
        cons["m"].executemany("INSERT INTO o VALUES (?)", [(n,) for n in names] + [("Company 00001 Foods West",)])
        t = time.monotonic()
        f = audit.check_entities(cons, [{"db": "m", "table": "o", "column": "name"}], 10, audit.Policy())
        self.assertLess(time.monotonic() - t, 2.0)
        self.assertTrue(any("Company 00001 Foods West" in d for d in f["details"]))


class Bench(Base):
    def _mail(self, path, rows):
        con = sqlite3.connect(str(path))
        con.executescript("""
            CREATE TABLE emails(id INTEGER PRIMARY KEY, message_id TEXT, subject TEXT, body TEXT);
            CREATE VIRTUAL TABLE emails_fts USING fts5(subject, body, content='emails', content_rowid='id');
        """)
        con.executemany("INSERT INTO emails VALUES (?,?,?,?)", rows)
        con.execute("INSERT INTO emails_fts(emails_fts) VALUES ('rebuild')")
        con.commit()
        con.close()

    SRC = {"db": "mail", "fts": "emails_fts", "table": "emails", "rowid_column": "id", "id_column": "id",
           "id_prefix": "mail:", "unit_column": "message_id", "snippet_column_index": 1, "locator_columns": ["subject"]}

    def test_search_continues_to_k_distinct_units(self):
        db = self.src / "m.db"
        rows = [(i, "<same@x>", "kombucha price", "kombucha price kombucha price") for i in range(1, 21)]
        rows.append((21, "<other@x>", "kombucha", "a different kombucha message"))
        self._mail(db, rows)
        con, _, _ = audit.open_readonly(db, audit.Policy())
        res = audit.fts_search(con, self.SRC, "kombucha", 5, audit.Policy())[0]
        con.close()
        self.assertEqual(sorted(r["unit"] for r in res), ["<other@x>", "<same@x>"])

    def test_reference_scored_on_message_id(self):
        db = self.src / "m.db"
        self._mail(db, [(1, "<dup@x>", "granola promo", "granola promo granola"),
                        (2, "<dup@x>", "granola promo", "granola promo")])
        con, _, _ = audit.open_readonly(db, audit.Policy())
        cases = {"cases": [{"id": "X1", "operation": "retrieve", "source": "mail", "question": "granola promo?",
                            "expected": ["mail:2"], "fts_query": "granola"}]}
        out = audit.run_bench(cases, {"mail": self.SRC}, {"mail": con}, 5, audit.Policy())
        con.close()
        self.assertEqual(list(out[0]["score"]["coverage"]), [1, 1])

    def test_query_terms_come_from_the_question(self):
        cases = json.loads((KIT / "bench" / "cases.json").read_text(encoding="utf-8"))["cases"]
        for c in cases:
            if not c.get("fts_query"):
                continue
            q_words = re.findall(r"[a-z0-9]+", c["question"].lower())
            syn = {k.lower(): v.lower() for k, v in (c.get("query_synonyms") or {}).items()}
            for term in re.findall(r"[A-Za-z0-9]+", c["fts_query"]):
                t = term.lower()
                if t in ("or", "and", "not"):
                    continue
                ok = any(w.startswith(t) or t.startswith(w) for w in q_words if len(w) > 2)
                if not ok and t in syn:
                    ok = syn[t] in c["question"].lower()
                self.assertTrue(ok, "%s: query term %r is not in the question" % (c["id"], term))

    def test_adapter_gets_no_answer_and_is_named_in_the_guarantee(self):
        with tempfile.TemporaryDirectory() as tmp:
            run(["demo", "--out", str(Path(tmp) / "audit-out")])
            seen = Path(tmp) / "keys.json"
            adapter = Path(tmp) / "my_search.py"
            adapter.write_text("import json\nNAME = 'spy'\n"
                               "def search(case, k):\n"
                               "    with open(%r, 'a') as fh:\n"
                               "        fh.write(json.dumps(sorted(case)) + '\\n')\n"
                               "    return []\n" % str(seen), encoding="utf-8")
            mp = json.loads((KIT / "mapping.example.json").read_text(encoding="utf-8"))
            for key in mp["databases"]:
                mp["databases"][key] = str(Path(tmp) / mp["databases"][key])
            for key in ("cases", "notes"):
                mp["bench"][key] = str(KIT / mp["bench"][key])
            mpath = Path(tmp) / "mapping.json"
            mpath.write_text(json.dumps(mp), encoding="utf-8")
            run(["checks", "--mapping", str(mpath), "--out", str(Path(tmp) / "o"), "--adapter", str(adapter)])
            keys = set()
            for line in seen.read_text(encoding="utf-8").splitlines():
                keys |= set(json.loads(line))
            self.assertFalse(keys & {"expected", "required_elements", "reference_answer", "reference_value"}, keys)
            r = results(Path(tmp) / "o")
            self.assertTrue(any("adapter" in g.lower() for g in r["guarantee"]), r["guarantee"])


class Wording(Base):
    def test_demo_wording_and_entities(self):
        code, out = run(["demo", "--out", str(self.out)])
        r = results(self.out / "report")
        text = " ".join(f["observation"] for f in r["checks"])
        self.assertIsNone(re.search(r"\ba [aeiou]", text), text)
        report = (self.out / "report" / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("before the first run, before the first run", report)
        ent = [f for f in r["checks"] if f["id"] == "entity_spellings"][0]
        self.assertTrue(any("Pell St." in d and "Pell Street" in d for d in ent["details"]), ent["details"])
        self.assertNotIn("imports no network module", " ".join(r["guarantee"]))
        self.assertNotIn("3.9", (KIT / "audit.py").read_text(encoding="utf-8"))

    def test_not_run_follows_the_options(self):
        db = self.src / "p.db"
        make_db(db, wal=False)
        run(["inventory", "--db", str(db), "--out", str(self.out), "--exact"])
        self.assertNotIn("use --exact", " ".join(results(self.out)["not_run"]))

    def test_root_excludes_backups_but_not_bakery(self):
        for name in ("bakery_sales.db", "sales.bak.db", "sales_bak.db"):
            make_db(self.src / name, wal=False)
        (self.src / "backup").mkdir()
        make_db(self.src / "backup" / "old.db", wal=False)
        run(["inventory", "--root", str(self.src), "--out", str(self.out)])
        r = results(self.out)
        files = [d["file"] for d in r["inventory"]["databases"]]
        self.assertEqual(files, ["bakery_sales.db"])
        excluded = " ".join(r["excluded_by_pattern"])
        for name in ("sales.bak.db", "sales_bak.db", "backup"):
            self.assertIn(name, excluded)


if __name__ == "__main__":
    unittest.main()
