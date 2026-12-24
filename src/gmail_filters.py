"""Keep Gmail filters in step with a local JSON rules file.

Syncing only ever creates filters. Filters already in Gmail that the rules file
does not describe are reported, never changed.
"""

import json
from pathlib import Path

# Narrower than the cleanup commands' full-mailbox scope: these can edit
# filters and labels but cannot read, move or delete mail.
FILTER_SCOPES = [
    "https://www.googleapis.com/auth/gmail.settings.basic",
    "https://www.googleapis.com/auth/gmail.labels",
]

RULE_KEYS = {
    "name", "label", "from", "query", "skip_inbox",
    "exclude_from", "exclude_rules", "trial",
}
CRITERIA_KEYS = ("from", "query", "negatedQuery")
MAX_CRITERIA_CHARS = 1400  # Gmail rejects criteria at roughly 1500 characters


class RulesError(ValueError):
    """The rules file cannot be turned into Gmail filters."""


def _any_of(senders):
    return " OR ".join(senders)


def load_rules(path: Path) -> list[dict]:
    if not path.exists():
        raise RulesError(f"{path} not found. Copy filters.example.json to start one.")
    try:
        rules = json.loads(path.read_text())["rules"]
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        raise RulesError(f'{path} must be JSON with a top-level "rules" list: {e}') from e

    names = set()
    for rule in rules:
        name = rule.get("name")
        if not name or name in names:
            raise RulesError(f"every rule needs a unique name (got {name!r})")
        names.add(name)
        unknown = rule.keys() - RULE_KEYS
        if unknown:
            raise RulesError(f"{name}: unknown keys {sorted(unknown)}")
        if not rule.get("label"):
            raise RulesError(f"{name}: needs a label")
        if not rule.get("from") and not rule.get("query"):
            raise RulesError(f'{name}: needs "from" or "query"')
    for rule in rules:
        missing = set(rule.get("exclude_rules", [])) - names
        if missing:
            raise RulesError(f"{rule['name']}: exclude_rules names unknown rules {sorted(missing)}")
        size = sum(len(v) for v in build_criteria(rule, rules).values())
        if size > MAX_CRITERIA_CHARS:
            raise RulesError(f"{rule['name']}: {size} characters of criteria; split the rule")
    return rules


def build_criteria(rule: dict, rules: list[dict]) -> dict:
    criteria = {}
    if rule.get("from"):
        criteria["from"] = _any_of(rule["from"])
    if rule.get("query"):
        criteria["query"] = rule["query"]
    excluded = list(rule.get("exclude_from", []))
    for other in rules:
        if other["name"] in rule.get("exclude_rules", []):
            excluded.extend(other.get("from", []))
    if excluded:
        criteria["negatedQuery"] = f"from:({_any_of(dict.fromkeys(excluded))})"
    return criteria


def build_filter(rule: dict, rules: list[dict], label_ids: dict[str, str]) -> dict:
    if rule["label"] not in label_ids:
        raise RulesError(f"{rule['name']}: no Gmail label called {rule['label']!r}")
    action = {"addLabelIds": [label_ids[rule["label"]]]}
    if rule.get("skip_inbox"):
        action["removeLabelIds"] = ["INBOX"]
    return {"criteria": build_criteria(rule, rules), "action": action}


def _key(gmail_filter: dict):
    """Identity of a filter, ignoring its ID and defaults Gmail adds on read."""
    criteria = gmail_filter.get("criteria", {})
    action = gmail_filter.get("action", {})
    other_criteria = {
        k: v for k, v in criteria.items()
        if k not in CRITERIA_KEYS and v and v != "unspecified"
    }
    return (
        tuple(" ".join(criteria.get(k, "").lower().split()) for k in CRITERIA_KEYS),
        json.dumps(other_criteria, sort_keys=True),
        frozenset(action.get("addLabelIds", [])),
        frozenset(action.get("removeLabelIds", [])),
        action.get("forward", ""),
    )


def describe(rule: dict, rules: list[dict]) -> str:
    where = "[-] skips inbox" if rule.get("skip_inbox") else "[+] stays in inbox"
    lines = [f"{rule['name']} -> {rule['label']}  {where}"]
    lines += [f"      {k}: {v}" for k, v in build_criteria(rule, rules).items()]
    return "\n".join(lines)


class FilterManager:
    def __init__(self, service, user_id="me"):
        self.user_id = user_id
        self.users = service.users()
        self.filters = self.users.settings().filters()

    def label_ids(self) -> dict[str, str]:
        res = self.users.labels().list(userId=self.user_id).execute()
        return {label["name"]: label["id"] for label in res.get("labels", [])}

    def existing(self) -> list[dict]:
        return self.filters.list(userId=self.user_id).execute().get("filter", [])

    def print_existing(self):
        names = {id: name for name, id in self.label_ids().items()}
        found = self.existing()
        for f in found:
            action = f.get("action", {})
            added = [names.get(i, i) for i in action.get("addLabelIds", [])]
            removed = [names.get(i, i) for i in action.get("removeLabelIds", [])]
            print(f"{f['id']}  {f.get('criteria', {})}  add={added} remove={removed}")
        print(f"{len(found)} filters in Gmail")

    def sync(self, rules: list[dict], dry_run: bool = True, include_trial: bool = False):
        label_ids = self.label_ids()
        # Build everything first so a bad rule stops the run before any write.
        wanted = [(rule, build_filter(rule, rules, label_ids)) for rule in rules]
        existing = self.existing()
        existing_keys = {_key(f) for f in existing}
        wanted_keys = {_key(f) for _, f in wanted}

        created = 0
        for rule, body in wanted:
            if _key(body) in existing_keys:
                print(f"exists   {rule['name']}")
            elif rule.get("trial") and not include_trial:
                print(f"held     {rule['name']} (trial rule; add --include-trial)")
            elif dry_run:
                print(f"would create  {describe(rule, rules)}")
                created += 1
            else:
                result = self.filters.create(userId=self.user_id, body=body).execute()
                print(f"created  {rule['name']} (id {result['id']})")
                created += 1

        extras = [f for f in existing if _key(f) not in wanted_keys]
        if extras:
            print(f"{len(extras)} other filters in Gmail are not in the rules file; left alone.")
        if dry_run:
            print(f"Dry run: {created} filters would be created. Add --confirm to create them.")
        else:
            print(f"Done. Created {created} filters.")

    def delete(self, filter_id: str, dry_run: bool = True):
        match = next((f for f in self.existing() if f["id"] == filter_id), None)
        if match is None:
            print(f"No filter with id {filter_id}")
            return
        if dry_run:
            print(f"Would delete filter {filter_id}: {match.get('criteria', {})}")
            return
        self.filters.delete(userId=self.user_id, id=filter_id).execute()
        print(f"Deleted filter {filter_id}")
