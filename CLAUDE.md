# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

**This repository is public.** Senders, account numbers, categories and amounts belong in the private files listed below, never in code, tests to be committed, docs or commit messages.

## Three tools, one Gmail sign-in helper

| Area | Code | Private input | Touches mail? |
|---|---|---|---|
| Inbox cleanup | `src/gmailer.py` | `src/messages.db` | Moves to Trash, only with `--confirm` |
| Gmail filters | `src/gmail_filters.py` | `filters.json` | Creates or deletes filters, only with `--confirm` |
| Monthly spending | `src/spending.py`, `statements.py`, `receipts.py` | the money folder, `~/code/money` | Never; read-only |

Load only what the task needs:
- **Cleanup or filters:** `.kiro/steering/gmailer.md` has the class, database, sign-in and safety details.
- **Spending:** the section below, then `~/code/money/CLAUDE.md` for the data side.
- `.kiro/work-items/` is mostly finished history. Skip it unless a task names a work item.

## Commands

Run from the repository root with the project's Python. Dependencies are in `src/requirements.txt`. There is no build, linter or CI.

```bash
.venv/bin/python src/gmailer.py --filters check      # validate filters.json offline
.venv/bin/python src/gmailer.py --filters sync       # preview; add --confirm to create
.venv/bin/python src/spending.py --month 2026-12     # report; add --write to update transactions.csv
.venv/bin/python src/spending.py --month 2026-12 --no-mail   # statements only; overwrites the report

# Tests run from src/
cd src && ../.venv/bin/python -m unittest test_gmailer test_gmail_filters test_spending
cd src && ../.venv/bin/python -m unittest test_spending.Ledger.test_rules_max_and_refund
```

The `test*` line in `.gitignore` keeps test files local, so they exist on the owner's Mac but not in a fresh clone.

## How spending works

`statements.py` and `receipts.py` only parse. `spending.build_ledger` holds the decisions:

1. **A statement must reconcile to the cent** or it is rejected and named in the report. Never loosen this check to make a file load.
2. **Statements win for the days they cover.** An email there only adds detail; one with no matching charge goes to "Needs a look" and is not counted.
3. **Email and CSV rows only fill days after an account's last statement.** An account with no statement loaded counts from its emails.
4. **The first matching rule in `spending-rules.json` sets the category.** Transfers, card payments, investments and income stay out of the total.

Amounts are `Decimal`, and negative means money out. To support a new sender, add a line to `PARSERS` in `receipts.py`. To change a category, account name or bill match, edit the rules file, not the code.

## Gotchas

- Every run overwrites that month's report. After `--no-mail`, rerun with mail or the report stays partial.
- Run one month at a time. Gmail rejects parallel requests from the same user (HTTP 429).
- `read_pdfs` starts worker processes, so scripts that call it need an `if __name__ == "__main__":` guard and cannot be piped in on stdin.
- `spending.py` stops when the Google sign-in expires, because scheduled runs have nobody to answer a browser prompt. `gmailer.py` opens the browser instead.
- Filter sync only adds. Editing a rule leaves the old filter in Gmail until it is deleted by ID.
- The Chase alert format in `PARSERS` was written before a real alert was seen. Check it against one before trusting it.
- A scheduled task runs `spending.py` from this folder on the 1st of each month, so leave the checkout on a branch that has it.
