# gmailer

## What this is

A command-line tool for bulk Gmail inbox cleanup. It fetches all message metadata and stores it in a local SQLite database (`src/messages.db`), then lets you query top senders or delete all messages from a specific sender. Deletion moves messages to Trash — not permanent — so you have a recovery window before Gmail auto-purges.

## Prerequisites

- Python 3.13+
- A Google Cloud project with the Gmail Application Programming Interface (API) enabled
- OAuth 2.0 credentials downloaded as `src/.env/credentials.json`

## Setup

```bash
git clone <repo-url>
cd gmailer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
mkdir -p src/.env
# Place your credentials.json at src/.env/credentials.json
```

## Auth

The first run opens a browser window for OAuth consent. After you approve, the token is cached at `src/.env/token.json` and reused on subsequent runs. If the token expires, it is refreshed automatically; if refresh fails, the browser flow runs again.

## Usage

Run from the repo root with the virtual environment (venv) active:

```bash
# Show top 20 senders by message count (fetches and stores all metadata on first run)
python3 src/gmailer.py --top 20

# Preview what would be deleted (dry run — safe, no changes made)
python3 src/gmailer.py --delete someone@example.com --dry-run

# Execute deletion (moves to Trash)
python3 src/gmailer.py --delete someone@example.com --confirm
```

Example output for `--top`:

```
  4821  newsletters@example.com
  1203  noreply@someservice.com
   874  updates@anothersite.com
```

Example output for `--dry-run`:

```
Would delete 4821 messages from newsletters@example.com
Sample IDs: ['abc123', 'def456', 'ghi789']
```

## Filters

Rules live in `filters.json` at the repo root (gitignored, because it names your senders). Start from `filters.example.json`. Labels must already exist in Gmail.

```bash
# Validate the rules file offline (no sign-in)
python3 src/gmailer.py --filters check

# Show the filters Gmail has now
python3 src/gmailer.py --filters list

# Preview missing filters, then create them
python3 src/gmailer.py --filters sync
python3 src/gmailer.py --filters sync --confirm

# Also create rules marked "trial"
python3 src/gmailer.py --filters sync --include-trial --confirm

# Remove one filter
python3 src/gmailer.py --filter-delete FILTER_ID --confirm
```

- Filter commands ask for their own Google consent (`gmail.settings.basic` and `gmail.labels`), cached in `src/.env/token-filters.json`. That sign-in cannot read or delete mail.
- `sync` only creates filters. If you edit a rule, the new version is added and the old filter stays until you delete it by ID.
- Filters apply to new mail only.

## Monthly spending report

Reads Chase statement PDFs and activity CSVs, then fills in newer days from receipt and bank-alert emails. It never changes mail.

```bash
.venv/bin/python src/spending.py --month 2026-12          # report
.venv/bin/python src/spending.py --month 2026-12 --write  # also update transactions.csv
```

- Needs `pdfplumber` in the venv and a `spending-rules.json` in the money folder (default `~/code/money`, change with `--money`).
- A statement must add up to its own closing balance or it is reported as unreadable and left out.
- Days a statement covers come only from the statement, so emails never double-count.
- Run one month at a time; Gmail rejects parallel requests.

## Safety notes

- `--delete` without `--confirm` always runs as a dry run — no messages are touched.
- Deletion uses Gmail's `trash` API (Application Programming Interface) call (`safe_delete`), which moves messages to Trash. This is **not** permanent deletion.
- To permanently delete, empty Trash via the Gmail UI or a separate API call. This tool does not do that.
