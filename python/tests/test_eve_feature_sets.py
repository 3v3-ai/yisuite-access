"""Eve's answer as the library reads it: the person's feature set decides, a missing level is
viewer, and a plan refusal says whether this person may buy (Buy vs "Ask your Owner")."""
from yisuite_access import reasons
from yisuite_access.core import AccessCore
from yisuite_access.decision import Person
from tests.example_model import ExampleModel

OWNER = Person(user_id=1, org_id=5, org_role='owner', plan_key='standard', plan_status='active', tid='acme')


class Eve:
    def __init__(self, doc, can_buy=True):
        self.doc, self.can_buy, self.checked = doc, can_buy, []

    def access_for(self, user_id, org_id=None):
        return self.doc

    def check(self, user_id, tenant):
        self.checked.append((user_id, tenant))
        return {'allowed': True, 'can_buy': self.can_buy}


def core(doc, **kw):
    return AccessCore('yimport', 'https://eve.test', ExampleModel(), client=Eve(doc, **kw), verifier=object())


def test_the_feature_set_decides_not_the_role():
    # The Owner's role holds 'tickets', but Eve's set here is tickets.list only.
    c = core({'workspaces': [{'key': 'acme', 'level': 'owner', 'feature_set': 'fs1'}],
              'feature_sets': {'fs1': ['tickets.list']}})
    assert c.decide(OWNER, ['tickets.list'], 'GET', '/t', 'acme').allowed
    assert c.decide(OWNER, ['tickets.create'], 'POST', '/t', 'acme').code == reasons.FEATURE_ACCESS_DENIED


def test_star_is_every_key_and_no_set_is_none():
    every = core({'workspaces': [{'key': 'acme', 'level': 'owner', 'feature_set': 'fs1'}], 'feature_sets': {'fs1': ['*']}})
    assert every.decide(OWNER, ['tickets.create'], 'POST', '/t', 'acme').allowed
    none = core({'workspaces': [{'key': 'acme', 'level': 'owner'}], 'feature_sets': {}})
    assert none.decide(OWNER, ['tickets.list'], 'GET', '/t', 'acme').code == reasons.FEATURE_ACCESS_DENIED


def test_an_older_eve_without_sets_falls_back_to_the_role():
    c = core({'workspaces': [{'key': 'acme', 'level': 'owner'}]})
    assert c.decide(OWNER, ['tickets.create'], 'POST', '/t', 'acme').allowed


def test_a_missing_level_is_viewer():
    c = core({'workspaces': [{'key': 'acme', 'feature_set': 'fs1'}], 'feature_sets': {'fs1': ['*']}})
    assert c.decide(OWNER, ['tickets.create'], 'POST', '/t', 'acme').code == reasons.WORKSPACE_READ_ONLY


def test_a_plan_refusal_says_whether_this_person_may_buy():
    doc = {'workspaces': [{'key': 'acme', 'level': 'owner', 'feature_set': 'fs1'}], 'feature_sets': {'fs1': ['*']}}
    c = core(doc, can_buy=True)
    d = c.decide(OWNER, ['ai.assistant'], 'GET', '/a', 'acme')   # 'standard' has no 'ai'
    assert d.code == reasons.PLAN_FEATURE and d.refusal.body()['can_buy'] is True
    assert c.client.checked == [(1, 'acme')]
    assert core(doc, can_buy=False).decide(OWNER, ['ai.assistant'], 'GET', '/a', 'acme').refusal.body()['can_buy'] is False
