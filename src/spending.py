#!/usr/bin/env python3
"""Monthly spending report: Chase statements for totals, email for the rest.

    python src/spending.py --month 2026-12        # report on one month
    python src/spending.py --month 2026-12 --write  # and update transactions.csv

Reads mail, never changes it. Days a statement covers come only from the
statement; email fills in later days, so nothing is counted twice.
"""

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path

import receipts
import statements
from statements import Txn

MONEY_DIR = Path.home() / "code/money"
MAIL_QUERY = ("after:{after} before:{before} -in:sent -category:promotions -category:social "
              "{{subject:(receipt OR payment OR paid OR order OR purchase OR renewed OR invoice OR transaction)"
              " from:paypal.com from:venmo.com from:no.reply.alerts@chase.com}}")
OUT = ("spend", "refund")


class Rules:
    def __init__(self, path: Path):
        data = json.loads(path.read_text())
        self.aliases = data.get("account_aliases", {})
        self.names = data.get("account_names", {})
        self.bills = data.get("bills", {})
        self.rules = [(re.compile(r["match"], re.I), r) for r in data["rules"]]

    def account(self, number):
        return self.aliases.get(number, number)

    def classify(self, t: Txn) -> tuple[str, str]:
        """Return (kind, category)."""
        for pattern, r in self.rules:
            if pattern.search(t.description) and abs(t.amount) <= Decimal(str(r.get("max", 10**9))):
                kind = r.get("kind", "spend")
                break
        else:
            kind, r = "spend", {"category": t.category or "Uncategorized"}
        if kind == "spend" and t.amount > 0:
            kind = "refund"
        return kind, r["category"]


def month_bounds(month: str) -> tuple[date, date]:
    first = date.fromisoformat(month + "-01")
    return first, (first + timedelta(days=32)).replace(day=1)


def fetch_mail(first: date, end: date) -> list[dict]:
    from google.auth.exceptions import RefreshError
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials
    from googleapiclient.discovery import build

    from gmailer import _BASE, _execute_with_retry

    # Never open a sign-in window here: a scheduled run has nobody to answer it.
    try:
        creds = Credentials.from_authorized_user_file(_BASE / ".env/token.json")
        if not creds.valid:
            creds.refresh(Request())
    except (RefreshError, FileNotFoundError, ValueError) as e:
        raise SystemExit("Gmail sign-in has expired. Run `.venv/bin/python src/gmailer.py --top 1` "
                         f"in ~/code/gmailer to sign in again, then rerun this. ({type(e).__name__})")
    api = build("gmail", "v1", credentials=creds).users().messages()
    query = MAIL_QUERY.format(after=first.strftime("%Y/%m/%d"), before=end.strftime("%Y/%m/%d"))
    ids, req = [], api.list(userId="me", q=query, maxResults=500)
    while req is not None:
        res = req.execute()
        ids += [m["id"] for m in res.get("messages", [])]
        req = api.list_next(req, res)
    found, service = {}, build("gmail", "v1", credentials=creds)
    for _ in range(4):  # a batch can drop single messages to rate limits
        todo = [i for i in ids if i not in found]
        for n in range(0, len(todo), 25):
            batch = service.new_batch_http_request(
                callback=lambda rid, res, err: found.update({rid: res}) if res else None)
            for i in todo[n:n + 25]:
                batch.add(api.get(userId="me", id=i, format="full"), request_id=i)
            _execute_with_retry(batch)
    if len(found) < len(ids):
        raise SystemExit(f"Only read {len(found)} of {len(ids)} emails; try again in a minute.")
    return list(found.values())


def match(receipt, txns, used, only_account="") -> Txn | None:
    """The bank row for a receipt: same amount, posted from a day before to a week after."""
    options = [t for i, t in enumerate(txns) if i not in used and -t.amount == receipt.amount
               and (not only_account or t.account == only_account)
               and -1 <= (t.posted - receipt.date).days <= 7]
    if not options:
        return None
    best = min(options, key=lambda t: abs((t.posted - receipt.date).days))
    used.add(next(i for i, t in enumerate(txns) if t is best))
    return best


def build_ledger(first, end, folder, rules, mail):
    """Everything dated in the month, plus notes on what could not be settled."""
    since = first - timedelta(days=5)
    stmts, bad = statements.read_pdfs(folder, since)
    covered = statements.coverage(stmts)
    rows = [t for s in stmts for t in s.txns]
    taken = Counter()
    for path in sorted(folder.glob("Chase*_Activity*.[cC][sS][vV]")):
        in_file = Counter()
        for t in statements.read_csv(path):
            # A CSV only adds days after the last statement.
            if t.posted <= covered.get(t.account, first - timedelta(days=1)):
                continue
            # Repeats inside one file are real purchases; repeats across files are overlap.
            key = (t.account, t.date, t.posted, t.description, t.amount)
            in_file[key] += 1
            if in_file[key] > taken[key]:
                taken[key] += 1
                rows.append(t)
    used, unmatched, details, email_only = set(), [], {}, set()
    found = receipts.merge([r for m in mail if (r := receipts.read_message(m))])
    for r in found:
        account = next((a for n in r.account.split()
                        if (a := rules.account(n)) in covered or a in rules.names), "")
        no_statement = account and account not in covered
        hit = match(r, rows, used, account if no_statement else "")
        if hit:
            details[id(hit)] = r.merchant
            continue
        end_day = covered.get(account) if account else min(covered.values(), default=None)
        if end_day and r.date + timedelta(days=4) <= end_day:
            unmatched.append(r)  # the statement covers this day and has no such charge
        else:
            if no_statement:
                email_only.add(account)
            rows.append(Txn(r.date, r.date, account or "?", r.merchant, -r.amount,
                            "email" if r.known else "email (check)"))
    ledger = []
    for t in rows:
        if first <= t.date < end:
            kind, category = rules.classify(t)
            ledger.append((t, kind, category, details.get(id(t), "")))
    ledger.sort(key=lambda row: (row[0].date, row[0].account, row[0].description))
    notes = [f"Could not read {b}" for b in bad] + statements.gaps(stmts)
    notes += [f"{rules.names.get(a, a)}: no statement loaded, so its charges come only from email"
              for a in sorted(email_only)]
    return ledger, covered, unmatched, notes


def usd(x):
    return f"-${-x:,.2f}" if x < 0 else f"${x:,.2f}"


def clean(desc):
    desc = re.sub(r"^(Recurring )?Card Purchase( With Pin| W/Cash)? \d\d/\d\d ", "", desc, flags=re.I)
    return re.sub(r"\s+(Web ID|PPD ID|CCD ID|Transaction#):.*| Card( \d{4})?$", "", desc).replace("|", "/")


def bill_check(bills_path, ledger, patterns):
    with open(bills_path, newline="") as f:
        bills = list(csv.DictReader(f))
    lines = []
    for b in bills:
        words = b["Bill Name"]
        pattern = patterns.get(words, re.escape(words))
        hits = [t for t, kind, cat, extra in ledger if kind == "spend"
                and (cat == words or re.search(pattern, f"{t.description} {extra}", re.I))]
        paid, expected = -sum((t.amount for t in hits), Decimal(0)), Decimal(b["Expected Amount"])
        state = "not seen" if not hits else "as expected" if abs(paid - expected) < 1 else \
                "higher (+)" if paid > expected else "lower (-)"
        lines.append((words, expected, paid if hits else None, state))
    return lines


def report(month, ledger, covered, unmatched, notes, rules, bills, today):
    spend = [row for row in ledger if row[1] in OUT]
    total = -sum((t.amount for t, *_ in spend), Decimal(0))
    by_cat, by_kind, by_acct = defaultdict(list), defaultdict(Decimal), defaultdict(Decimal)
    for t, kind, cat, extra in ledger:
        by_kind[kind] += t.amount
        if kind in OUT:
            by_cat[cat].append((t, extra))
            by_acct[t.account] -= t.amount
    _, end = month_bounds(month)
    out = [f"# Spending: {month}", "", f"**Total spent: {usd(total)}** across {len(spend)} transactions", ""]
    behind = [a for a, d in sorted(covered.items()) if d < min(end, today) - timedelta(days=1)]
    if behind:
        out += ["**Not final.** After these dates the report only has what email shows:", ""]
        out += [f"- {rules.names.get(a, a)}: statement ends {covered[a]}" for a in behind] + [""]
    out += ["## By category", "", "| Category | Spent | Share | Count |", "|---|--:|--:|--:|"]
    cats = sorted(((-sum(t.amount for t, _ in v), k, len(v)) for k, v in by_cat.items()), reverse=True)
    out += [f"| {k} | {usd(v)} | {v / total:.0%} | {n} |" for v, k, n in cats if total]
    out += ["", "## By account", "", "| Account | Spent |", "|---|--:|"]
    out += [f"| {rules.names.get(a, a)} | {usd(v)} |" for a, v in sorted(by_acct.items(), key=lambda x: -x[1])]
    out += ["", "## Not counted as spending", ""]
    labels = {"income": "Money in", "investment": "Moved to investments",
              "transfer": "Card payments and transfers between your accounts (net)"}
    out += [f"- {label}: {usd(by_kind[k] if k != 'investment' else -by_kind[k])}"
            for k, label in labels.items() if k in by_kind]
    out += ["", "## Bills", "", "| Bill | Expected | Paid | Status |", "|---|--:|--:|---|"]
    out += [f"| {n} | {usd(e)} | {usd(p) if p is not None else ''} | {s} |" for n, e, p, s in bills]
    review = [(t, extra) for t, k, c, extra in ledger if k in OUT and
              (c in ("Uncategorized", "To confirm") or "check" in t.source)]
    if review or unmatched or notes:
        out += ["", "## Needs a look", ""]
        out += [f"- {t.date} {clean(t.description)} {usd(-t.amount)} ({t.source})" for t, _ in review]
        out += [f"- {r.date} {r.merchant} {usd(r.amount)}: emailed receipt with no matching bank charge"
                for r in unmatched]
        out += [f"- {n}" for n in notes]
    out += ["", "## Every transaction", "", "| Date | Account | Description | Category | Amount | Source |",
            "|---|---|---|---|--:|---|"]
    out += [f"| {t.date} | {t.account} | {clean(t.description)}{f' ({x})' if x else ''} | {c} | {usd(-t.amount)} | {t.source} |"
            for t, k, c, x in ledger if k in OUT]
    return "\n".join(out) + "\n"


def write_transactions(path: Path, month: str, ledger):
    """Replace this month's rows in the sheet import file; leave other months alone."""
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        fields, rows = reader.fieldnames, list(reader)
    y, m = month.split("-")
    rows = [r for r in rows if not (r["Transaction Date"][:2] == m and r["Transaction Date"][-4:] == y)]
    for t, kind, cat, extra in ledger:
        if kind in OUT:
            rows.append(dict(zip(fields, [t.date.strftime("%m/%d/%Y"), t.posted.strftime("%m/%d/%Y"),
                                          clean(t.description), cat, "Sale" if kind == "spend" else "Return",
                                          str(t.amount), extra, f"{t.account} {t.source}", ""])))
    rows.sort(key=lambda r: (r["Transaction Date"][-4:], r["Transaction Date"][:5]))
    tmp = path.with_suffix(".tmp")
    with open(tmp, "w", newline="") as f:
        w = csv.DictWriter(f, fields)
        w.writeheader()
        w.writerows(rows)
    tmp.replace(path)


def main():
    last_month = (date.today().replace(day=1) - timedelta(days=1)).strftime("%Y-%m")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--month", default=last_month, help="YYYY-MM (default: last month)")
    p.add_argument("--money", type=Path, default=MONEY_DIR, help="money folder")
    p.add_argument("--no-mail", action="store_true", help="statements and CSVs only")
    p.add_argument("--write", action="store_true", help="also update finance-tracker/transactions.csv")
    a = p.parse_args()
    first, end = month_bounds(a.month)
    rules = Rules(a.money / "spending-rules.json")
    mail = [] if a.no_mail else fetch_mail(first, end)
    ledger, covered, unmatched, notes = build_ledger(first, end, a.money / "imports/chase", rules, mail)
    tracker = a.money / "finance-tracker"
    bills = bill_check(tracker / "bills.csv", ledger, rules.bills)
    text = report(a.month, ledger, covered, unmatched, notes, rules, bills, date.today())
    out = a.money / "reports" / f"{a.month}.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text(text)
    if a.write:
        write_transactions(tracker / "transactions.csv", a.month, ledger)
    print(text.split("## Every transaction")[0])
    print(f"Full report: {out}")


if __name__ == "__main__":
    main()
