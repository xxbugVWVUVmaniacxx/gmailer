import base64
import json
import sys
import tempfile
import unittest
from datetime import date
from decimal import Decimal as D
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import receipts
import spending
import statements
from statements import StatementError, Txn

DEPOSIT = """December 17, 2026throughJanuary 20, 2027
Beginning Balance $100.00
12/30 12/29 Withdrawal -40.00 60.00
01/04 Recurring Card Purchase 01/02 Acme Anytown US Card -10.00 50.00
4444
01/05 Payroll 1,000.00 1,050.00
Ending Balance $1,050.00"""
CARD = """Previous Balance $20.00
New Balance $16.99
Opening/Closing Date 12/13/26 - 01/12/27
Transaction Merchant $ Amount
12/28 AUTOMATIC PAYMENT - THANK YOU -20.00
01/02 & ACME .99
01/03 STORE 16.00"""


def mail(sender, subject, body, day="2026-12-10", id="m1"):
    from datetime import datetime
    ms = int(datetime.fromisoformat(day + "T12:00").timestamp() * 1000)
    data = base64.urlsafe_b64encode(body.encode()).decode().rstrip("=")
    return {"id": id, "internalDate": str(ms), "payload": {
        "mimeType": "text/html", "body": {"data": data},
        "headers": [{"name": "From", "value": sender}, {"name": "Subject", "value": subject}]}}


class Statements(unittest.TestCase):
    def test_deposit_years_and_inner_dates(self):
        s = statements.parse_deposit(DEPOSIT, "1111", "x")
        self.assertEqual([t.date for t in s.txns], [date(2026, 12, 29), date(2027, 1, 2), date(2027, 1, 5)])
        self.assertEqual(s.txns[0].posted, date(2026, 12, 30))

    def test_card_signs(self):
        s = statements.parse_card(CARD, "2222", "x")
        self.assertEqual([t.amount for t in s.txns], [D("20.00"), D("-0.99"), D("-16.00")])
        self.assertEqual(s.txns[1].description, "ACME")

    def test_missing_row_is_rejected(self):
        with self.assertRaises(StatementError):
            statements.parse_deposit(DEPOSIT.replace("01/05 Payroll 1,000.00 1,050.00\n", ""), "1", "x")
        with self.assertRaises(StatementError):
            statements.parse_card(CARD.replace("01/03 STORE 16.00", ""), "1", "x")


class Mail(unittest.TestCase):
    def test_paypal_and_shop_receipt_count_once(self):
        a = receipts.read_message(mail("service@paypal.com", "Receipt for your PayPal payment",
            "Payment to Xsolla Inc. a@b.com Note to payment Total $20.00 USD Payment method: CHASE x- 1111"))
        b = receipts.read_message(mail("Xsolla <mailer@xsolla.com>", "Your receipt", "Total US$ 20.00"))
        merged = receipts.merge([a, b])
        self.assertEqual(len(merged), 1)
        self.assertEqual((merged[0].merchant, merged[0].account), ("Xsolla (Path of Exile)", "1111"))

    def test_alert_and_receipt_count_once_but_second_alert_stays(self):
        alert = lambda i: receipts.read_message(mail("Chase <no.reply.alerts@chase.com>",
            "Your $5.00 transaction with STEAM", "Account (...2222) Merchant STEAM Amount $5.00", id=i))
        shop = receipts.read_message(mail("a@steampowered.com", "your Steam purchase!", "Total: $5.00"))
        merged = receipts.merge([shop, alert("a"), alert("b")])
        self.assertEqual([r.account for r in merged], ["2222", "2222"])

    def test_paypal_authorization(self):
        r = receipts.read_message(mail("service@paypal.com", "SHOP...: $1.99\xa0USD",
            "Authorized with SHOP.... Hello, J Total $1.99 USD Authorized with CHASE Checking ••1111"))
        self.assertEqual((r.amount, r.account, r.merchant), (D("1.99"), "1111", "SHOP"))

    def test_failed_and_requested_payments_ignored(self):
        self.assertIsNone(receipts.read_message(mail("billing@utility.example", "Payment Failed", "Amount paid $50.00")))
        self.assertIsNone(receipts.read_message(mail("service@paypal.com", "You've got a money request", "$500.00")))

    def test_same_amount_from_one_shop_kept_twice(self):
        m = [receipts.read_message(mail("a@steampowered.com", "your Steam purchase!", "Total: $5.00", id=i)) for i in "ab"]
        self.assertEqual(len(receipts.merge(m)), 2)


class Ledger(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir))
        (self.dir / "r.json").write_text(json.dumps({"account_aliases": {"4444": "1111"},
            "account_names": {"1111": "Checking", "3333": "Spare card"}, "rules": [
            {"match": "payroll", "category": "Pay", "kind": "income"},
            {"match": "zg", "category": "Water", "max": 1000}, {"match": "zg", "category": "Rent"}]}))
        self.rules = spending.Rules(self.dir / "r.json")
        self.stmt = statements.Statement("s", "1111", date(2026, 11, 19), date(2026, 12, 20), [
            Txn(date(2026, 12, 10), date(2026, 12, 11), "1111", "PAYPAL X", D("-20.00"), "statement")])
        self._read = statements.read_pdfs
        statements.read_pdfs = lambda *_: ([self.stmt], [])
        self.addCleanup(lambda: setattr(statements, "read_pdfs", self._read))

    def build(self, *msgs):
        return spending.build_ledger(date(2026, 12, 1), date(2027, 1, 1), self.dir, self.rules, list(msgs))

    def steam(self, amount, day):
        return mail("a@steampowered.com", "your Steam purchase!", f"card ending in 4444 Total: ${amount}", day)

    def test_receipt_on_statement_is_not_added_again(self):
        ledger, *_ = self.build(self.steam("20.00", "2026-12-10"))
        self.assertEqual(len(ledger), 1)
        self.assertEqual(ledger[0][3], "Steam")

    def test_receipt_after_statement_is_added_and_missing_one_is_flagged(self):
        ledger, _, unmatched, _ = self.build(self.steam("7.00", "2026-12-20"), self.steam("9.00", "2026-12-05"))
        self.assertEqual([t.amount for t, *_ in ledger], [D("-20.00"), D("-7.00")])
        self.assertEqual([r.amount for r in unmatched], [D("9.00")])

    def csv(self, name, *amounts):
        (self.dir / name).write_text("Transaction Date,Post Date,Description,Category,Type,Amount,Memo\n" + "".join(
            f"12/20/2026,12/21/2026,CAFE,Food,Sale,{a},\n" for a in amounts))

    def test_identical_csv_charges_both_count_but_overlapping_files_do_not(self):
        self.csv("Chase2222_Activity_a.CSV", "-5.00", "-5.00")
        self.csv("Chase2222_Activity_b.CSV", "-5.00", "-5.00", "-8.00")
        ledger, *_ = self.build()
        self.assertEqual(sorted(t.amount for t, *_ in ledger if t.account == "2222"),
                         [D("-8.00"), D("-5.00"), D("-5.00")])

    def alert(self, amount, card):
        return mail("Chase <no.reply.alerts@chase.com>", f"Your ${amount} transaction with CAFE",
                    f"Account (...{card}) Merchant CAFE Amount ${amount}", "2026-12-10")

    def test_card_without_statements_counts_from_its_alerts(self):
        # $20.00 also equals an unrelated checking row, which must not swallow it.
        ledger, _, unmatched, notes = self.build(self.alert("20.00", "3333"), self.alert("3.00", "3333"))
        self.assertEqual([t.amount for t, *_ in ledger if t.account == "3333"], [D("-20.00"), D("-3.00")])
        self.assertEqual(unmatched, [])
        self.assertTrue(any("Spare card: no statement" in n for n in notes))

    def test_alert_missing_from_a_loaded_statement_is_still_flagged(self):
        ledger, _, unmatched, _ = self.build(self.alert("3.00", "1111"))
        self.assertEqual((len(ledger), len(unmatched)), (1, 1))

    def test_rules_max_and_refund(self):
        t = lambda d, a: Txn(date(2026, 12, 1), date(2026, 12, 1), "1", d, D(a), "s")
        self.assertEqual(self.rules.classify(t("ZG", "-200")), ("spend", "Water"))
        self.assertEqual(self.rules.classify(t("ZG", "-2000")), ("spend", "Rent"))
        self.assertEqual(self.rules.classify(t("STORE", "5")), ("refund", "Uncategorized"))

    def test_rewrite_keeps_other_months(self):
        p = self.dir / "t.csv"
        p.write_text("Transaction Date,Post Date,Description,Category,Type,Amount,Memo,Source,Bill Match\n"
                     "04/01/2026,04/01/2026,OLD,Housing,Sale,-1,,x,\n")
        ledger, *_ = self.build()
        for _ in range(2):
            spending.write_transactions(p, "2026-12", ledger)
        self.assertEqual(len(p.read_text().splitlines()), 3)


if __name__ == "__main__":
    unittest.main()
