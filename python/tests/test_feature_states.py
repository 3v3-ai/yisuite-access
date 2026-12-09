"""Charge by feature: a lost feature's states, strict limits, and the core's cache and reports."""
import pytest

from yisuite_access import feature_state, org_limit
from yisuite_access.client import EveUnavailable
from yisuite_access.core import AccessCore
from yisuite_access.decision import Person
from tests.example_model import ExampleModel

MODEL = ExampleModel()
LOST = {'b': ['core'], 'add': [], 'rm': [], 'lim': {'tickets_per_month': 5}, 'st': 'live',
        'gr': ['banking.import'], 'ro': ['ai.assistant'], 'sx': 1}


def test_feature_state_on_grace_read_only_off():
    assert feature_state(LOST, 'tickets.list', MODEL) == 'on'
    assert feature_state(LOST, 'banking.import', MODEL) == 'grace'
    assert feature_state(LOST, 'ai.assistant', MODEL) == 'read_only'
    assert feature_state(LOST, 'mystery.key', MODEL) == 'off'


def test_a_strict_app_counts_an_unknown_limit_as_zero():
    assert org_limit(LOST, 'tickets_per_month') == 5
    assert org_limit(LOST, 'not_known') == 0
    assert org_limit({**LOST, 'sx': None}, 'not_known') is None


class Client:
    def __init__(self):
        self.down = False
        self.reported = []

    def access_for(self, uid, org=None):
        if self.down:
            raise EveUnavailable('down')
        return {'workspaces': [{'key': 'acme', 'level': 'owner', 'status': 'ready'}]}

    def report_decisions(self, rows):
        self.reported.extend(rows)


@pytest.fixture
def core():
    return AccessCore('yimport', 'https://eve.test', MODEL, client=Client(), verifier=object())


OWNER = Person(user_id=1, org_id=5, org_type='client', org_role='owner', ent=LOST, tid='acme')


def test_read_only_feature_is_shown_but_not_written(core):
    assert core.decide(OWNER, ['ai.assistant'], 'GET', '/a', 'acme').allowed
    d = core.decide(OWNER, ['ai.assistant'], 'GET', '/a', 'acme', writes=True)
    assert not d.allowed and d.code == 'FEATURE_READ_ONLY'


def test_a_write_is_refused_when_eve_is_down_even_with_a_cached_answer(core):
    assert core.decide(OWNER, ['tickets.list'], 'GET', '/t', 'acme').allowed
    core.client.down = True
    core.doc_ttl = 0
    assert core.decide(OWNER, ['tickets.list'], 'GET', '/t', 'acme').allowed
    assert core.decide(OWNER, ['tickets.create'], 'POST', '/t', 'acme').refusal.status == 503


def test_event_naming_orgs_drops_only_their_answers(core):
    core.docs = {(1, 5, None): (0, {}), (7, 6, None): (0, {})}
    core.webhook_secret = ''
    core.handle_event = AccessCore.handle_event.__get__(core)
    import yisuite_access.core as c
    ok = c.signature_ok
    c.signature_ok = lambda *a: True
    try:
        assert core.handle_event(b'', '', {'id': 1, 'topic': 'grant.changed', 'payload': {'reason': 'access_changed', 'org_ids': [5]}}) == 'applied'
    finally:
        c.signature_ok = ok
    assert list(core.docs) == [(7, 6, None)]


def test_decisions_are_counted_per_org_and_sent(core):
    core.decide(OWNER, ['ai.assistant'], 'POST', '/a', 'acme')
    core.flush_decisions()
    assert {'org_id': 5, 'feature': 'ai.assistant', 'outcome': 'FEATURE_READ_ONLY', 'count': 1} in core.client.reported


def test_a_company_is_found_by_its_id_or_its_key():
    doc = {'workspaces': [{'id': '0f2c-acme-id', 'key': 'acme', 'level': 'owner', 'status': 'ready'}]}
    assert AccessCore.find_workspace(doc, 'acme').key == 'acme'
    assert AccessCore.find_workspace(doc, '0F2C-ACME-ID').key == 'acme'
    assert AccessCore.find_workspace(doc, 'other') is None
    assert AccessCore.find_workspace({'workspaces': [{'key': 'old', 'level': 'owner'}]}, 'None') is None
