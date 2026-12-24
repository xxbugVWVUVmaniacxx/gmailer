import json, os, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
sys.path.insert(0, os.path.dirname(__file__))
import gmailer
import gmail_filters as gf
from google.auth.exceptions import RefreshError

LABELS = {"A": "L1", "B": "L2"}
RULES = [
    {"name": "a", "label": "A", "from": ["x@y.com", "z.com"]},
    {"name": "b", "label": "B", "query": "category:promotions", "skip_inbox": True,
     "trial": True, "exclude_rules": ["a"], "exclude_from": ["q.com"]},
]

def manager(existing=()):
    s = MagicMock(); u = s.users()
    u.labels().list().execute.return_value = {"labels": [{"name": k, "id": v} for k, v in LABELS.items()]}
    f = u.settings().filters()
    f.list().execute.return_value = {"filter": list(existing)} if existing else {}
    f.create.return_value.execute.return_value = {"id": "new"}
    f.create.reset_mock(); f.delete.reset_mock()
    f.create.return_value.execute.return_value = {"id": "new"}
    return gf.FilterManager(s), f

class T(unittest.TestCase):
    def load(self, rules):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "r.json"; p.write_text(json.dumps({"rules": rules}))
            return gf.load_rules(p)

    def test_build(self):
        self.assertEqual(gf.build_filter(RULES[0], RULES, LABELS),
            {"criteria": {"from": "x@y.com OR z.com"}, "action": {"addLabelIds": ["L1"]}})
        self.assertEqual(gf.build_filter(RULES[1], RULES, LABELS),
            {"criteria": {"query": "category:promotions", "negatedQuery": "from:(q.com OR x@y.com OR z.com)"},
             "action": {"addLabelIds": ["L2"], "removeLabelIds": ["INBOX"]}})

    def test_dry_run_writes_nothing(self):
        m, f = manager(); m.sync(RULES, include_trial=True); f.create.assert_not_called()

    def test_trial_held_then_included(self):
        m, f = manager(); m.sync(RULES, dry_run=False); self.assertEqual(f.create.call_count, 1)
        m, f = manager(); m.sync(RULES, dry_run=False, include_trial=True); self.assertEqual(f.create.call_count, 2)

    def test_existing_not_duplicated_and_extras_kept(self):
        have = gf.build_filter(RULES[0], RULES, LABELS) | {"id": "1"}
        have["criteria"] = have["criteria"] | {"sizeComparison": "unspecified"}
        m, f = manager([have, {"id": "2", "criteria": {"from": "other"}, "action": {}}])
        m.sync(RULES, dry_run=False); f.create.assert_not_called(); f.delete.assert_not_called()

    def test_missing_label_stops_before_writes(self):
        m, f = manager()
        with self.assertRaises(gf.RulesError):
            m.sync(RULES + [{"name": "c", "label": "Nope", "from": ["c"]}], dry_run=False)
        f.create.assert_not_called()

    def test_bad_rules(self):
        for bad in ([{"name": "a", "label": "A"}], [RULES[0], RULES[0]],
                    [dict(RULES[0], skipinbox=True)], [dict(RULES[0], exclude_rules=["zz"])],
                    [dict(RULES[0], **{"from": ["x" * 1500]})]):
            with self.assertRaises(gf.RulesError): self.load(bad)

    def test_delete_needs_confirm(self):
        m, f = manager([{"id": "2"}]); m.delete("2"); f.delete.assert_not_called()
        m.delete("2", dry_run=False); f.delete.assert_called_once()

    def test_expired_refresh_token_signs_in_again(self):
        with tempfile.TemporaryDirectory() as d, patch.object(gmailer, "_BASE", Path(d)), \
             patch.object(gmailer, "build"), patch.object(gmailer, "Credentials") as C, \
             patch.object(gmailer, "InstalledAppFlow") as F:
            env = Path(d) / ".env"; env.mkdir(); (env / "token.json").write_text("old"); (env / "t.json").write_text("old")
            C.from_authorized_user_file.return_value = MagicMock(valid=False, expired=True, refresh=MagicMock(side_effect=RefreshError()))
            F.from_client_secrets_file().run_local_server.return_value.to_json.return_value = "new"
            gmailer.Gmailer(["s"], "t.json")
            self.assertEqual((env / "t.json").read_text(), "new")
            self.assertEqual((env / "token.json").read_text(), "old")

if __name__ == "__main__":
    unittest.main()
