# Retrieval audit kit

One Python file, `audit.py`, that examines SQLite search stores and a Claude/MCP configuration **without changing them**, and measures what a full-text search finds for a set of business questions.

Standard library only. No network module. No language model, local or remote.

## What it guarantees, and how that is tested

- **No changes to source files.** Every database is opened with SQLite's read-only URI (`mode=ro`) and `PRAGMA query_only`. Before and after the run the kit records each file's size, modification time and a SHA-256 (whole file up to 2 MiB, first and last MiB above that), and lists every file in each database's folder. The report says what changed, if anything.
- **Report written to a separate local folder** (`--out`). The HTML report embeds its styles: it loads nothing from the internet.
- **No network calls.** Check the imports yourself:

  ```
  grep -nE "^ *(import|from) " audit.py
  ```
  PowerShell: `Select-String -Pattern '^ *(import|from) ' audit.py`

### WAL databases

Opening a WAL-mode database makes SQLite create `-wal` and `-shm` files next to it, even read-only. So the kit reads the 100-byte header first (without opening the database), and:

| Situation | What the kit does |
|---|---|
| Rollback journal | Opens with `mode=ro`. |
| WAL, `-wal` and `-shm` already present (a writer has it open) | Opens with `mode=ro`; SQLite uses the existing files, as any reader does. |
| WAL, no `-wal`/`-shm` | **Not opened.** The report says why. |
| same, with `--ingestion-stopped` | Opens with `immutable=1`: no lock, no file created. Only when nothing writes to the file during the run; otherwise SQLite can return wrong results. |
| same, with `--wal-sidecars-ok` | Opens with `mode=ro` and reports the two files SQLite created. |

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
Tables, columns, indexes, triggers, views, FTS5 tables (tokenizer, columns, content mode, sync triggers), vector tables or fixed-length embedding columns, and relations to confirm. Row counts come from `sqlite_stat1` when it exists (`--exact` counts, with a time budget per query). `--root` skips folders and files whose names look like backups (`--exclude` adds patterns).

The Claude/MCP part reads `.mcp.json`, `claude_desktop_config.json`, `.claude/settings*.json`, skills, agents and commands **as text**: no server is started. Values of `env`, `headers` and secret-looking arguments are masked before anything is written. It reports five things separately: servers configured, tools declared, permissions configured, behaviour verified (always none in this mode) and what was not examined.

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
| Names identical once case, punctuation and legal suffixes are set aside | candidate matches, no automatic merge |

Each finding has an observation, an interpretation and a possible consequence. The FTS5 `integrity-check` needs write access and is never run.

Ctrl+C stops after the current query; `--max-seconds` bounds each query; `--limit` bounds the examples kept.

## Question bench

`bench/cases.json` holds the questions, the reference passages, the FTS5 query actually run (translated by hand, and shown as such) and, for a calculation, the SQL and its controls. It was committed before the first run; `bench/audit_notes.json` was written after it (see the git history).

Three levels are kept apart: **retrieval** is measured (reference-evidence coverage@k: reference passages found in the top k; not recall, since the reference list may not be exhaustive), **justification** is reviewed by hand for the main case only, **answer** is not evaluated because the demo generates no answer.

`--adapter my_search.py` replaces the direct FTS5 query with your own `search(case, k)` function, so the same bench can test another search path. It returns a list of `{"id", "unit", "locator", "score", "snippet"}`.

## Demo corpus

- Short quoted excerpts of two public KeHE Distributors documents, with page and section (`demo_corpus/excerpts.json`). The documents are not redistributed: `sources.json` gives their URLs; download them once, by hand, to check the quotes.
- An extract of USDA FoodData Central Branded Foods (CC0 1.0), kept exactly as returned (`demo_corpus/catalog_usda.json`).
- A **synthetic** test set: invented emails, attachments, organisations and a sample Claude project (`fixtures_synthetic/`). Its defects are injected on purpose and listed in `mail.json`.

No sales figures are included. Sales-data calculations are not evaluated by this demo.

## Tests

```
python -m unittest discover -s tests -v
```
The GitHub Actions workflow runs them on Windows, Linux and macOS with Python 3.10 and 3.13, runs the demo in a folder whose name contains a space, and checks that inspecting a WAL file creates nothing next to it.

## Limits

The kit examines files and configuration. It does not judge an agent's answers, does not start MCP servers, and does not replace a review of the search code, the agent's instructions or the data pipeline.
