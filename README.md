# Retrieval audit kit

One Python entry point, `audit.py`, standard library only. It examines SQLite search stores and a Claude/MCP configuration without writing to them, and measures what a full-text search finds for a set of business questions.

The demo data and the question bench live in this repository (`demo_corpus/`, `fixtures_synthetic/`, `bench/`): clone it, or download the ZIP, to run the demo. Python 3.10 or later, with the `sqlite3` module and FTS5 (the python.org builds have both).

## What it guarantees, and how that is tested

- **Read-only opening.** Every database is opened with SQLite's read-only URI (`mode=ro`) and `PRAGMA query_only`, which refuse writes. Before and after the run the kit records each database's size, modification time and SHA-256 (whole file up to 2 MiB, first and last MiB above that), hashes its `-wal`, `-shm` and `-journal` files, and lists every file in each database's folder. The report lists every difference with its likely cause, and never attributes one to the kit without proof.
- **What read-only means on a live WAL database.** Any WAL reader, this kit included, records its read position in the `-shm` file: that is SQLite's coordination between processes, not a change to data. A writer working during the run also changes `-wal` and `-shm`. Reading logically without writing and leaving every file byte-identical are two different promises: for the second, run the kit on a consistent copy prepared by the owner (for example `sqlite3 live.db ".backup copy.db"`), not on a raw copy of the main file.
- **Report written to a separate local folder** (`--out`). The HTML report embeds its styles: it loads nothing from the internet.
- **No network call.** `audit.py` opens no socket and starts no process. The test suite runs the demo under Python audit hooks and fails on any socket, any process started, or any import of `socket`, `ssl`, `http.client` or `urllib.request`. Check the imports yourself:

  ```
  grep -nE "^ *(import|from) " audit.py
  ```
  PowerShell: `Select-String -Pattern '^ *(import|from) ' audit.py`

These guarantees cover `audit.py`. Code you load with `--adapter` is yours: the plan and the report show its path and SHA-256, and say that it is not covered.

### WAL databases

Opening a WAL-mode database makes SQLite create `-wal` and `-shm` files next to it, even read-only. So the kit reads the 100-byte header first (without opening the database), and:

| Situation | What the kit does |
|---|---|
| Rollback journal | Opens with `mode=ro`. Each query reads its own snapshot: holding one read lock for the whole pass would block writers. The report says so. |
| WAL, `-wal` and `-shm` both present (a writer has it open) | Opens with `mode=ro` and holds one read transaction, so every check of the pass sees the same committed state. |
| WAL, only one of `-wal`/`-shm` (a copy, or a writer that stopped abruptly) | **Not opened**: `immutable=1` would ignore the transactions still in `-wal`, and a normal open would create the missing file. `--wal-sidecars-ok` opens it with `mode=ro` and reports the file SQLite created. |
| WAL, no `-wal`/`-shm` | **Not opened.** The report says why. |
| same, with `--ingestion-stopped` | Opens with `immutable=1`: no lock, no file created. Only when nothing writes to the file during the run; otherwise SQLite can return wrong results. |
| same, with `--wal-sidecars-ok` | Opens with `mode=ro` and reports the two files SQLite created. |

A locked, unreadable or interrupted file is reported as not opened or not read, with the reason; the run goes on with the other files.

## Commands

Every command accepts `--plan`, which prints what would be opened and stops.

```
python audit.py demo
```
Builds three small demo databases in `audit-out/demo_dbs` from the files in this repository, audits them, and writes `audit-out/report/report.html`.

```
python audit.py inventory --db "D:\path\to\your.db" --plan
python audit.py inventory --db "D:\path\to\your.db" --db "D:\path\to\other.db" --out "D:\audit-out"
python audit.py inventory --root "D:\path\to\your project folder" --plan
python audit.py inventory --claude-config "D:\path\to\your project folder" --plan
```
Tables, columns, indexes, triggers, views, FTS5 tables (tokenizer, columns, content mode, sync triggers), vector tables or fixed-length embedding columns (sampled from at most 1,000 rows), and relations to confirm. Row counts come from `sqlite_stat1` when it exists (`--exact` counts, with a time budget per query). `--root` skips folders and files whose names look like backups (`*backup*`, `*.bak`, `*_bak`, `*.old`, `* copy`, `copy of *` and similar; `--exclude` adds patterns) and names each one it skipped, in the console and in the report.

The Claude/MCP part reads `.mcp.json`, `claude_desktop_config.json`, `.claude/settings*.json`, skills, agents and commands **as text**: no server is started. Values of `env`, `headers` and secret-looking arguments are masked before anything is written. It reports separately: servers configured, tools declared, permissions configured, skills, agents and commands, behaviour verified (always none in this mode) and what was not examined.

```
python audit.py checks --mapping mapping.example.json --plan
python audit.py checks --mapping mapping.example.json
python audit.py checks --mapping mapping.example.json --ingestion-stopped
```
Checks need a mapping file that names your tables and columns (see `mapping.example.json`, which points at the demo files; run `demo` first). A check whose table or column is missing is reported as skipped. The second line skips `mail.db`, a WAL file; the third opens it with `immutable=1`.

| Check | Label in the report |
|---|---|
| FTS5 index vs its source table, through the `<fts>_docsize` table | candidate index drift |
| Rows with no extracted text | extraction unavailable, reason to determine |
| Repeated keys such as Message-ID | potential copies, to interpret by provenance |
| Child rows whose parent is missing | candidate orphans |
| Names identical once case, punctuation, common abbreviations (St, Intl...) and legal suffixes are set aside | candidate matches, no automatic merge |

Each finding has an observation, an interpretation and a possible consequence. The FTS5 `integrity-check` needs write access and is never run.

**Bounded work.** Each check reads at most `--scan-rows` rows per table (default 200,000) and says so in its scope when the table has more; table sizes come from `sqlite_stat1`. `--exact` reads every row and counts exactly. `--max-seconds` bounds each query and the name comparison; `--limit` bounds the examples kept. Ctrl+C stops after the current query and writes the report of what finished; a second Ctrl+C stops at once, without a report.

**What is written.** `results.json` and `report.html` hold counts, ids and at most `--limit` examples per check; for the bench, at most k results per question, each with a snippet of at most 400 characters and locator values of at most 200. The full text of passages and emails is exported only by `demo`, for the public excerpts and the synthetic mail set.

## Question bench

`bench/cases.json` holds the questions, the reference passages, the FTS5 query actually run (translated by hand from the question; any word not in the question is declared with the words it stands for) and, for a calculation, the SQL and its controls. The reference answers were written before the recorded run; later changes are listed in its `revisions`. `bench/audit_notes.json` was written after the first run.

Three levels are kept apart: **retrieval** is measured (reference-evidence coverage@k: reference passages found in the top k; not recall, since the reference list may not be exhaustive), **justification** is reviewed by hand for the main case only, **answer** is not evaluated because the demo generates no answer.

Results and references are scored on the same unit: copies of an email (same Message-ID) count once, and the search reads further results until it has k distinct units or reaches its row limit, which the report flags.

`--adapter my_search.py` replaces the direct FTS5 query with your own `search(case, k)` function, so the same bench can test another search path. `case` holds only `id`, `question`, `source` and `query` (never the reference answer); the function returns a list of `{"id", "unit", "locator", "score", "snippet"}`.

## Demo corpus

- Short quoted excerpts of two public KeHE Distributors documents, with page and section (`demo_corpus/excerpts.json`). The documents are not redistributed: `sources.json` gives their URLs; download them once, by hand, to check the quotes.
- An extract of USDA FoodData Central Branded Foods (CC0 1.0), kept exactly as returned (`demo_corpus/catalog_usda.json`).
- A **synthetic** test set: invented emails, attachments, organisations and a sample Claude project (`fixtures_synthetic/`). Its defects are injected on purpose and listed in `mail.json`.

No sales figures are included. Sales-data calculations are not evaluated by this demo.

## Tests

```
python -m unittest discover -s tests -v
```
The GitHub Actions workflow runs them on Windows, Linux and macOS with Python 3.10 and 3.13, runs the demo in a folder whose name contains a space, and checks that inspecting a WAL file creates nothing next to it. `tests/test_regressions.py` holds one test per defect found in review (live WAL writer, `-wal` without `-shm`, locked and unreadable files, Ctrl+C, one snapshot per pass, bounded checks, no full export in `checks`, distinct units and unit scoring, query words, wording). The CI validates these scenarios; it is not a load test on a large installation.

## Limits

The kit examines files and configuration. It does not judge an agent's answers, does not start MCP servers, and does not replace a review of the search code, the agent's instructions or the data pipeline.
