"""Read Chase statement PDFs and activity CSVs into plain transactions.

Amounts are signed from the owner's side: negative is money out. Every PDF must
reconcile to the cent against its own balances or it is rejected.
"""

import csv
import re
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path

PDF_NAME = re.compile(r"(\d{8})-statements-(\d{4})-")
CSV_NAME = re.compile(r"Chase(\d{4})_Activity", re.I)
MONEY = r"-?\$?[\d,]*\.\d{2}"
DEPOSIT_ROW = re.compile(rf"^(\d\d/\d\d) (.+?) ({MONEY}) ({MONEY})$")
CARD_ROW = re.compile(rf"^(\d\d/\d\d) (.+?) ({MONEY})$")
INNER_DATE = re.compile(r"^(\d\d/\d\d) |(?:Purchase|Withdrawal|Return)\s+(\d\d/\d\d) ")


class StatementError(ValueError):
    """A statement could not be read or does not add up."""


@dataclass
class Txn:
    date: date
    posted: date
    account: str
    description: str
    amount: Decimal
    source: str
    category: str = ""


@dataclass
class Statement:
    path: str
    account: str
    start: date
    end: date
    txns: list


def money(text: str) -> Decimal:
    return Decimal(re.sub(r"[$,+]", "", text))


def _day(mmdd: str, end: date) -> date:
    """Give an MM/DD the year that puts it on or before the closing date."""
    month, day = map(int, mmdd.split("/"))
    year = end.year if (month, day) <= (end.month, end.day) else end.year - 1
    return date(year, month, day)


def _visible(obj) -> bool:
    # Chase prints invisible white layout markers that overlap real rows.
    return obj["object_type"] != "char" or obj.get("non_stroking_color") not in ((1,), (1, 1, 1), 1)


def pdf_text(path: Path) -> str:
    import pdfplumber

    with pdfplumber.open(path) as pdf:
        return "\n".join(p.filter(_visible).extract_text() or "" for p in pdf.pages)


def _find(pattern, text, path):
    m = re.search(pattern, text)
    if not m:
        raise StatementError(f"{path}: could not find {pattern!r}")
    return m


def parse_deposit(text: str, account: str, path: str) -> Statement:
    span = _find(r"(\w+ \d+, \d{4})\s*through\s*(\w+ \d+, \d{4})", text, path)
    start, end = (datetime.strptime(g, "%B %d, %Y").date() for g in span.groups())
    balance = money(_find(rf"Beginning Balance ({MONEY})", text, path)[1])
    closing = money(_find(rf"Ending Balance ({MONEY})", text, path)[1])
    txns = []
    for line in text.splitlines():
        m = DEPOSIT_ROW.match(line.strip())
        if not m:
            continue
        posted, desc, amount, after = m.groups()
        amount, after = money(amount), money(after)
        if balance + amount != after:
            raise StatementError(f"{path}: running balance breaks at {line!r}")
        balance = after
        posted = _day(posted, end)
        inner = INNER_DATE.search(desc)
        when = _day(inner[1] or inner[2], posted) if inner else posted
        desc = re.sub(r"^\d\d/\d\d ", "", desc)
        txns.append(Txn(when, posted, account, desc, amount, "statement"))
    if balance != closing:
        raise StatementError(f"{path}: rows end at {balance}, statement says {closing}")
    return Statement(path, account, start, end, txns)


def parse_card(text: str, account: str, path: str) -> Statement:
    span = _find(r"Opening/Closing Date (\S+) - (\S+)", text, path)
    start, end = (datetime.strptime(g, "%m/%d/%y").date() for g in span.groups())
    previous = money(_find(rf"Previous Balance ({MONEY})", text, path)[1])
    closing = money(_find(rf"New Balance ({MONEY})", text, path)[1])
    txns, charged = [], Decimal(0)
    body = text[_find(r"\$ Amount", text, path).start():]
    for line in body.splitlines():
        m = CARD_ROW.match(line.strip())
        if not m:
            continue
        day, desc, amount = m.groups()
        charged += money(amount)
        when = _day(day, end)
        desc = desc.removeprefix("& ")  # Pay Over Time eligibility mark
        txns.append(Txn(when, when, account, desc, -money(amount), "statement"))
    if previous + charged != closing:
        raise StatementError(f"{path}: rows give {previous + charged}, statement says {closing}")
    return Statement(path, account, start, end, txns)


def read_pdf(path: Path) -> Statement:
    m = PDF_NAME.search(path.name)
    if not m:
        raise StatementError(f"{path.name}: not a Chase statement file name")
    text = pdf_text(path)
    parse = parse_card if "Opening/Closing Date" in text else parse_deposit
    return parse(text, m[2], path.name)


def _try_pdf(path):
    try:
        return read_pdf(path)
    except Exception as e:  # reported to the user, never silently dropped
        return f"{path.name}: {e}"


def read_pdfs(folder: Path, since: date) -> tuple[list[Statement], list[str]]:
    paths = [
        p for p in sorted(folder.glob("*-statements-*.pdf"))
        if (m := PDF_NAME.search(p.name)) and datetime.strptime(m[1], "%Y%m%d").date() >= since
    ]
    with ProcessPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_try_pdf, paths))
    # The same statement downloaded twice ("...-1.pdf") must count once.
    good = list({(r.account, r.start, r.end): r for r in results if isinstance(r, Statement)}.values())
    return good, [r for r in results if isinstance(r, str)]


def read_csv(path: Path) -> list[Txn]:
    m = CSV_NAME.search(path.name)
    if not m:
        raise StatementError(f"{path.name}: not a Chase activity file name")
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    head, txns = rows[0], []
    for raw in rows[1:]:
        row = dict(zip(head, raw))
        if not row.get("Amount"):
            continue
        posted = datetime.strptime(row.get("Posting Date") or row["Post Date"], "%m/%d/%Y").date()
        when = row.get("Transaction Date")
        when = datetime.strptime(when, "%m/%d/%Y").date() if when else posted
        txns.append(Txn(when, posted, m[1], row["Description"].strip(), money(row["Amount"]),
                        "activity csv", row.get("Category", "")))
    return txns


def coverage(statements: list[Statement]) -> dict[str, date]:
    ends = {}
    for s in statements:
        ends[s.account] = max(s.end, ends.get(s.account, s.end))
    return ends


def gaps(statements: list[Statement]) -> list[str]:
    """Accounts whose statements do not follow on from one another."""
    found, by_account = [], {}
    for s in sorted(statements, key=lambda s: s.start):
        prev = by_account.get(s.account)
        if prev and (s.start - prev.end).days > 1:
            found.append(f"{s.account}: nothing between {prev.end} and {s.start}")
        by_account[s.account] = s
    return found
