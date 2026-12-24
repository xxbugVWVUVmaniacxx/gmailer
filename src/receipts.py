"""Pull payments out of receipt, bill and bank-alert emails. Read-only."""

import base64
import html
import re
from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from email.utils import parseaddr

AMT = r"\$\s*([\d,]+\s*\.\s*\d{2})"
# sender pattern, subject pattern, amount pattern, merchant (text, or a pattern with a group)
PARSERS = [
    (r"no\.reply\.alerts@chase\.com", r"transaction with|debit card|\bpurchase\b", rf"{AMT}",
     re.compile(r"(?:transaction with|Merchant|Description)\s+(.+?)(?:\s+(?:Amount|Date|Made on)\b|$)")),
    (r"@paypal\.com", r"^You sent a", rf"You sent {AMT}", re.compile(r"USD to (.+?) Transaction")),
    (r"@paypal\.com", r"^Receipt for", rf"Total {AMT}", re.compile(r"Payment to (.+?) (?:\S+@\S+ )?Note to")),
    (r"@paypal\.com", r": \$[\d.,]+ USD$", rf"Total {AMT}", re.compile(r"Authorized with (.+?)\.* Hello")),
    (r"venmo@venmo\.com", r"^You paid", rf"You paid .+? {AMT}", re.compile(r"You paid (.+?) \$")),
    (r"@steampowered\.com", r"purchase", rf"Total: {AMT}", "Steam"),
    (r"@comet\.zillow\.com", r"payment is underway", rf"Payment amount: {AMT}", "Rent (Zillow)"),
    (r"@et\.geico\.com", r"received your .*payment", rf"Payment Amount {AMT}", "GEICO"),
    (r"@account\.xfinity\.com", r"thanks for your payment", rf"Payment amount: {AMT}", "Xfinity"),
    (r"verizonwireless\.com", r"received your payment", rf"Payment amount: {AMT}", "Verizon"),
    (r"@xsolla\.com", r"receipt", rf"Total US{AMT}", "Xsolla (Path of Exile)"),
    (r"@gotinder\.com", r"renewed", rf"Total: {AMT}", "Tinder"),
]
# Anything else that looks like a finished payment is kept but marked for review.
PAID_SUBJECT = re.compile(r"receipt|payment (?:received|confirm|success)|order.*(?:confirmed|for)\b"
                          r"|your order\b.*#|invoice.*paid|has been renewed", re.I)
NOT_PAID = re.compile(r"failed|declined|request|cancel|shipped|shipment|deliver|refund|reminder"
                      r"|scheduled|you received|% off|sale\b", re.I)
TOTAL = re.compile(rf"(?:order total|grand total|total(?: paid| charged)?|amount paid|payment amount)\W{{0,3}}(?:US)?{AMT}", re.I)
CARD = re.compile(r"(?:ending in|x-|••|\(?\.\.\.)\s*(\d{4})\b", re.I)


@dataclass
class Receipt:
    id: str
    date: date
    merchant: str
    amount: Decimal
    account: str
    sender: str
    subject: str
    known: bool


def body_text(payload: dict) -> str:
    parts = {}

    def walk(part):
        data = part.get("body", {}).get("data")
        if data and part["mimeType"] in ("text/plain", "text/html"):
            text = base64.urlsafe_b64decode(data + "==").decode("utf-8", "replace")
            parts[part["mimeType"]] = parts.get(part["mimeType"], "") + text
        for child in part.get("parts", []):
            walk(child)

    walk(payload)
    text = parts.get("text/html") or parts.get("text/plain", "")
    text = re.sub(r"(?is)<(style|script|head)\b.*?</\1>", " ", text)
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    return re.sub(r"[\s\u034f\u200b\u200c\u00ad\u2007\ufeff\xa0]+", " ", text).strip()


def _amount(text):
    return Decimal(re.sub(r"[\s,]", "", text))


def read_message(msg: dict) -> Receipt | None:
    head = {h["name"].lower(): h["value"] for h in msg["payload"].get("headers", [])}
    name, sender = parseaddr(head.get("from", ""))
    subject = " ".join(head.get("subject", "").split())  # PayPal uses non-breaking spaces
    when = datetime.fromtimestamp(int(msg["internalDate"]) / 1000).date()

    def make(merchant, amount, text, known):
        # May include customer numbers; the caller keeps the one it knows as a card.
        numbers = " ".join(dict.fromkeys(CARD.findall(text)))
        return Receipt(msg["id"], when, merchant[:60], _amount(amount), numbers,
                       sender, subject, known)

    for from_pat, subj_pat, amt_pat, merchant in PARSERS:
        if not re.search(from_pat, sender, re.I) or not re.search(subj_pat, subject, re.I):
            continue
        text = body_text(msg["payload"])
        found = re.search(amt_pat, f"{subject} {text}")
        if not found:
            return None
        if not isinstance(merchant, str):
            m = merchant.search(f"{subject} {text}")
            merchant = m[1].strip(" .") if m else name or sender
        return make(merchant, found[1], text, True)

    if sender.endswith("chase.com") or not PAID_SUBJECT.search(subject) or NOT_PAID.search(subject):
        return None
    text = body_text(msg["payload"])
    totals = TOTAL.findall(text)
    return make(name or sender, totals[-1], text, False) if totals and _amount(totals[-1]) else None


def merge(receipts: list[Receipt], days: int = 3) -> list[Receipt]:
    """Fold emails about one payment (shop, PayPal, Chase alert) into one receipt."""
    kept = []  # [receipt, senders already folded in]
    for r in sorted(receipts, key=lambda r: (r.date, not r.known)):
        payer = r.sender.endswith(("paypal.com", "chase.com"))
        for k, senders in kept:
            if (k.amount == r.amount and r.sender not in senders and abs((k.date - r.date).days) <= days
                    and (payer or any(s.endswith(("paypal.com", "chase.com")) for s in senders))):
                senders.add(r.sender)
                k.account = f"{k.account} {r.account}".strip()
                if not payer:
                    k.merchant = r.merchant
                break
        else:
            kept.append((r, {r.sender}))
    return [k for k, _ in kept]
