"""Switch first: a route that needs a company works on the token's company (tid) only."""
import hashlib
import hmac
import json

from yisuite_access import reasons
from yisuite_access.client import EveUnavailable
from yisuite_access.core import AccessCore
from yisuite_access.decision import Person
from tests.example_model import ExampleModel

DOC = {'workspaces': [{'id': 'id-a', 'key': 'acme', 'name': 'Acme Pte Ltd', 'level': 'owner', 'status': 'ready'},
                      {'id': 'id-b', 'key': 'beta', 'name': 'Beta Pte Ltd', 'level': 'owner', 'status': 'ready'}]}


class Client:
    def __init__(self, doc=DOC):
        self.doc, self.down = doc, False

    def access_for(self, uid, org=None):
        if self.down:
            raise EveUnavailable('down')
        return self.doc


def core(doc=DOC):
    return AccessCore('yimport', 'https://eve.test', ExampleModel(), client=Client(doc), verifier=object(),
                      webhook_secret='s', report_decisions=False)


IN_A = Person(user_id=1, org_id=5, org_role='owner', plan_key='standard', plan_status='active', tid='id-a')


def test_the_token_company_is_used_when_the_request_names_none_or_the_same():
    c = core()
    assert c.decide(IN_A, ['tickets.list'], 'GET', '/t', None, workspace_required=True).allowed
    assert c.decide(IN_A, ['tickets.list'], 'GET', '/t', 'acme').allowed      # by key
    assert c.decide(IN_A, ['tickets.list'], 'GET', '/t', 'ID-A').allowed      # by id, any case


def test_another_company_is_refused_with_its_name_even_one_the_person_may_open():
    d = core().decide(IN_A, ['tickets.list'], 'GET', '/t', 'beta')
    assert d.code == reasons.COMPANY_NOT_CHOSEN and d.refusal.status == 403
    assert d.refusal.message == 'Switch to Beta Pte Ltd in Yi.Suite to work on it.'


def test_no_tid_is_refused_never_a_fallback():
    no_tid = Person(**{**IN_A.__dict__, 'tid': None})
    assert core().decide(no_tid, ['tickets.list'], 'GET', '/t', 'acme').code == reasons.COMPANY_NOT_CHOSEN
    assert core({'workspaces': []}).decide(no_tid, ['tickets.list'], 'GET', '/t', None,
                                           workspace_required=True).code == reasons.NO_COMPANY


def test_3v3_staff_may_name_any_company():
    staff = Person(**{**IN_A.__dict__, 'tid': None, 'platform_role': 'platform-admin'})
    assert core().decide(staff, ['tickets.list'], 'GET', '/t', 'beta').allowed


def test_eve_down_is_503_access_check_unavailable():
    c = core()
    c.client.down = True
    d = c.decide(IN_A, ['tickets.create'], 'POST', '/t', 'acme')
    assert d.code == reasons.ACCESS_CHECK_UNAVAILABLE and d.refusal.status == 503


def _signed(c, data):
    body = json.dumps(data).encode()
    sig = 'sha256=' + hmac.new(b's', body, hashlib.sha256).hexdigest()
    return body, sig


class Verifier:
    def verify(self, token):
        return {'sub': '1', 'aud': 'yimport', 'tid': 'id-a'}


def test_user_deactivated_ends_that_person_at_once_and_dedupes_on_the_header_id():
    c = core()
    c.verifier = Verifier()
    assert c.person('t') is not None
    data = {'id': 9, 'topic': 'user.deactivated', 'payload': {'user_id': 1}}
    body, sig = _signed(c, data)
    assert c.handle_event(body, sig, data, event_id='9') == 'applied'
    assert c.person('t') is None
    assert c.handle_event(body, sig, data, event_id='9') == 'duplicate'
