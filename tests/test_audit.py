"""Stdlib tests. Run: python -m unittest discover -s tests -v"""
import ast
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

KIT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(KIT))
import audit  # noqa: E402

NETWORK_MODULES = {"socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx", "ftplib", "smtplib",
                   "poplib", "imaplib", "telnetlib", "xmlrpc", "asyncio", "aiohttp", "websocket", "websockets"}


def run(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = audit.main(argv)
    return code, buf.getvalue()


def listing(folder):
    return {e.name: (e.stat().st_size, e.stat().st_mtime_ns) for e in os.scandir(folder) if e.is_file()}


def make_db(path, wal):
    con = sqlite3.connect(str(path))
    if wal:
        con.execute("PRAGMA journal_mode=WAL")
    con.executescript("""
        CREATE TABLE docs(id INTEGER PRIMARY KEY, body TEXT);
        CREATE VIRTUAL TABLE docs_fts USING fts5(body, content='docs', content_rowid='id');
        INSERT INTO docs(body) VALUES ('first text'), ('second text'), ('third text');
        INSERT INTO docs_fts(docs_fts) VALUES ('rebuild');
    """)
    con.commit()
    if wal:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    for suf in ("-wal", "-shm"):
        p = Path(str(path) + suf)
        if p.exists():
            p.unlink()


class ReadOnly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src = Path(self.tmp.name) / "source folder with spaces"
        self.src.mkdir()
        self.out = Path(self.tmp.name) / "out"

    def tearDown(self):
        self.tmp.cleanup()

    def test_wal_without_sidecars_is_not_opened_and_nothing_is_created(self):
        db = self.src / "live data.db"
        make_db(db, wal=True)
        before = listing(self.src)
        code, out = run(["inventory", "--db", str(db), "--out", str(self.out)])
        self.assertEqual(code, 0)
        self.assertEqual(listing(self.src), before)
        res = json.loads((self.out / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(res["source_files"][0]["open_mode"], "skipped")
        self.assertTrue(res["source_files_untouched"])
        self.assertIn("Not opened", out)

    def test_wal_sidecars_ok_reports_the_two_files(self):
        db = self.src / "live.db"
        make_db(db, wal=True)
        run(["inventory", "--db", str(db), "--out", str(self.out), "--wal-sidecars-ok"])
        res = json.loads((self.out / "results.json").read_text(encoding="utf-8"))
        created = res["directories"][0]["created"]
        self.assertEqual(sorted(created), ["live.db-shm", "live.db-wal"])
        self.assertFalse(res["source_files_untouched"])
        self.assertIn("SQLite created", res["guarantee"][0])
        self.assertTrue(all(c["created_by_kit"] for c in res["changes"]))

    def test_ingestion_stopped_opens_wal_without_creating_files(self):
        db = self.src / "frozen.db"
        make_db(db, wal=True)
        before = listing(self.src)
        run(["inventory", "--db", str(db), "--out", str(self.out), "--ingestion-stopped"])
        self.assertEqual(listing(self.src), before)
        res = json.loads((self.out / "results.json").read_text(encoding="utf-8"))
        self.assertIn("immutable=1", res["source_files"][0]["open_mode"])
        self.assertEqual(res["inventory"]["databases"][0]["tables"][0]["name"], "docs")

    def test_rollback_database_is_untouched(self):
        db = self.src / "plain.db"
        make_db(db, wal=False)
        before = listing(self.src)
        h = audit.fingerprint(db, full=True)
        run(["inventory", "--db", str(db), "--out", str(self.out)])
        self.assertEqual(listing(self.src), before)
        self.assertEqual(audit.fingerprint(db, full=True), h)

    def test_wal_with_a_live_writer_is_read_without_new_files(self):
        db = self.src / "busy.db"
        make_db(db, wal=True)
        writer = sqlite3.connect(str(db))
        writer.execute("INSERT INTO docs(body) VALUES ('written by the live process')")
        writer.commit()
        try:
            names = set(listing(self.src))
            run(["inventory", "--db", str(db), "--out", str(self.out), "--exact"])
            self.assertEqual(set(listing(self.src)), names)
            res = json.loads((self.out / "results.json").read_text(encoding="utf-8"))
            self.assertEqual(res["source_files"][0]["open_mode"], "mode=ro")
            self.assertEqual(res["inventory"]["databases"][0]["tables"][0]["rows"]["value"], 4)
        finally:
            writer.close()

    def test_writes_are_refused(self):
        db = self.src / "plain.db"
        make_db(db, wal=False)
        con, mode, note = audit.open_readonly(db, audit.Policy())
        with self.assertRaises(sqlite3.OperationalError):
            con.execute("INSERT INTO docs(body) VALUES ('x')")
        con.close()

    def test_plan_opens_nothing(self):
        db = self.src / "live.db"
        make_db(db, wal=True)
        before = listing(self.src)
        code, out = run(["inventory", "--db", str(db), "--plan", "--out", str(self.out)])
        self.assertEqual(code, 0)
        self.assertIn("nothing below has been opened", out)
        self.assertEqual(listing(self.src), before)
        self.assertFalse(self.out.exists())

    def test_header_is_read_without_opening(self):
        db = self.src / "w.db"
        make_db(db, wal=True)
        self.assertEqual(audit.read_header(db)["journal"], "wal")
        db2 = self.src / "r.db"
        make_db(db2, wal=False)
        self.assertEqual(audit.read_header(db2)["journal"], "rollback")


class Checks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fts_drift_found_through_docsize(self):
        db = self.dir / "d.db"
        make_db(db, wal=False)
        con = sqlite3.connect(str(db))
        con.execute("INSERT INTO docs(body) VALUES ('added after the index')")
        con.commit()
        con.close()
        entry, con = audit.inventory_db("d", db, audit.Policy())
        f = audit.check_fts_sync(con, "d", entry["fts"][0], 10, audit.Policy())
        con.close()
        self.assertEqual(f["label"], "candidate index drift")
        self.assertEqual(f["details"], ["id = 4"])

    def test_missing_column_is_skipped_not_guessed(self):
        db = self.dir / "d.db"
        make_db(db, wal=False)
        con, _, _ = audit.open_readonly(db, audit.Policy())
        f = audit.check_duplicates(con, "d", {"table": "docs", "column": "message_id"}, 10, audit.Policy())
        con.close()
        self.assertEqual(f["status"], "skipped")

    def test_entity_normalisation(self):
        self.assertEqual(audit.normalise_entity("NATURE'S PATH FOODS, INC."), audit.normalise_entity("Nature's Path Foods Inc."))
        self.assertEqual(audit.normalise_entity("Pell Street"), audit.normalise_entity("Pell St."))
        self.assertNotEqual(audit.normalise_entity("Pell Street"), audit.normalise_entity("Bell Street"))

    def test_secrets_are_masked(self):
        proj = self.dir / "proj"
        proj.mkdir()
        (proj / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {
            "command": "python", "args": ["srv.py", "--api-key", "abc", "token=xyz", "sk1234567890abcdefghijklmnop"],
            "env": {"SECRET": "value-123"}}}}), encoding="utf-8")
        m = audit.mcp_inventory([proj])
        text = json.dumps(m)
        for secret in ("abc", "xyz", "value-123", "sk1234567890abcdefghijklmnop"):
            self.assertNotIn('"%s"' % secret, text)
        self.assertNotIn("xyz", text)
        self.assertEqual(m["behaviour_verified"], [])


class Demo(unittest.TestCase):
    def test_demo_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out = run(["demo", "--out", tmp])
            self.assertEqual(code, 0)
            res = json.loads((Path(tmp) / "report" / "results.json").read_text(encoding="utf-8"))
            self.assertTrue(res["source_files_untouched"])
            cases = {c["id"]: c for c in res["bench"]["cases"]}
            self.assertEqual(len(cases), 14)
            self.assertEqual(cases["C12"]["value"], [29, 29, 4])
            self.assertIn("validation", cases["C01"])
            labels = {f["label"] for f in res["checks"]}
            self.assertIn("candidate index drift", labels)
            report = (Path(tmp) / "report" / "report.html").read_text(encoding="utf-8")
            for needle in ("<script", "<link", "src=", "url(", "@import"):
                self.assertNotIn(needle, report)

    def test_checks_command_with_example_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            run(["demo", "--out", str(Path(tmp) / "audit-out")])
            mp = json.loads((KIT / "mapping.example.json").read_text(encoding="utf-8"))
            for k in mp["databases"]:
                mp["databases"][k] = str(Path(tmp) / mp["databases"][k])
            for k in ("cases", "notes"):
                mp["bench"][k] = str(KIT / mp["bench"][k])
            mpath = Path(tmp) / "mapping.json"
            mpath.write_text(json.dumps(mp), encoding="utf-8")
            code, out = run(["checks", "--mapping", str(mpath), "--out", str(Path(tmp) / "checks-out")])
            self.assertEqual(code, 0)
            res = json.loads((Path(tmp) / "checks-out" / "results.json").read_text(encoding="utf-8"))
            modes = {f["file"]: f["open_mode"] for f in res["source_files"]}
            self.assertEqual(modes["mail.db"], "skipped")  # WAL file, no flag given
            self.assertTrue(res["source_files_untouched"])

    def test_adapter_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            run(["demo", "--out", str(Path(tmp) / "audit-out")])
            adapter = Path(tmp) / "my_search.py"
            adapter.write_text("NAME = 'test adapter'\n"
                               "def search(case, k):\n"
                               "    return [{'id': 'SPP-1.3', 'unit': 'SPP-1.3', 'locator': {}, 'score': 0, 'snippet': ''}]\n",
                               encoding="utf-8")
            mp = json.loads((KIT / "mapping.example.json").read_text(encoding="utf-8"))
            for k in mp["databases"]:
                mp["databases"][k] = str(Path(tmp) / mp["databases"][k])
            for k in ("cases", "notes"):
                mp["bench"][k] = str(KIT / mp["bench"][k])
            mpath = Path(tmp) / "mapping.json"
            mpath.write_text(json.dumps(mp), encoding="utf-8")
            run(["checks", "--mapping", str(mpath), "--out", str(Path(tmp) / "o"), "--adapter", str(adapter)])
            res = json.loads((Path(tmp) / "o" / "results.json").read_text(encoding="utf-8"))
            c01 = [c for c in res["bench"]["cases"] if c["id"] == "C01"][0]
            self.assertEqual(c01["path_tested"], "adapter: test adapter")
            self.assertEqual(c01["score"]["coverage"], [1, 4])


class Cli(unittest.TestCase):
    def test_missing_arguments_exit_cleanly(self):
        for argv in (["inventory"], ["checks"], ["inventory", "--db", "no/such/file.db"],
                     ["checks", "--mapping", "no/such/mapping.json"], ["nope"]):
            with self.assertRaises(SystemExit) as cm, redirect_stdout(io.StringIO()):
                sys.stderr, saved = io.StringIO(), sys.stderr
                try:
                    audit.main(argv)
                finally:
                    sys.stderr = saved
            self.assertEqual(cm.exception.code, 2, argv)

    def test_no_network_module_is_imported(self):
        tree = ast.parse((KIT / "audit.py").read_text(encoding="utf-8"))
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                names.add((node.module or "").split(".")[0])
        self.assertFalse(names & NETWORK_MODULES, names & NETWORK_MODULES)


if __name__ == "__main__":
    unittest.main()
