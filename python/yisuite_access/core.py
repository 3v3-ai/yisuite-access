"""The framework-neutral part of the adapters: who is this, what does Eve say, decide, events.

Flask and FastAPI adapters are thin: they pull the token and the request facts out of their
framework and call this.

Eve's answer is cached per person and org, and asked again when the token's access version
moves or Eve says organizations changed (grant.changed { org_ids }). When Eve can't be reached, reads use the
last answer; writes are refused (503 ACCESS_CHECK_UNAVAILABLE).

Switch first: a route that needs a company works on the token's company (tid). A request naming
another one is refused with COMPANY_NOT_CHOSEN; only 3v3 staff (platform-admin) may name any company.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from dataclasses import replace
from typing import Optional

from . import reasons
from .client import EveClient, EveUnavailable
from .decision import AppModel, Decision, Person, WorkspaceAccess, decide, feature_state
from .events import Dedupe, signature_ok
from .reasons import Refusal
from .tokens import TokenVerifier, lapsed_since_from_document, person_from_claims


class AccessCore:
    def __init__(self, app_slug: str, eve_url: str, model: AppModel, client_secret: str = '', webhook_secret: str = '',
                 issuer: str = 'https://api.3v3.ai', subscribe_url: Optional[str] = 'https://www.3v3.ai/billing',
                 verifier=None, client=None, doc_ttl: float = 30.0, stale_ok: float = 600.0,
                 report_decisions: Optional[bool] = None):
        self.app_slug, self.model = app_slug, model
        self.verifier = verifier or TokenVerifier(app_slug, f'{eve_url.rstrip("/")}/.well-known/jwks.json', issuer)
        self.client = client or EveClient(eve_url, client_secret, app_slug=app_slug)
        self.webhook_secret, self.subscribe_url = webhook_secret, subscribe_url
        self.dedupe = Dedupe()
        self.docs: dict = {}
        self.doc_ttl, self.stale_ok = doc_ttl, stale_ok
        self.tally: Counter = Counter()
        self._tally_lock = threading.Lock()
        self._report = client is None if report_decisions is None else report_decisions
        self._last_flush = time.monotonic()
        # user.deactivated: their tokens still verify for up to 15 minutes; refuse them meanwhile.
        self.deactivated: dict = {}

    DEACTIVATED_FOR = 20 * 60.0

    def person(self, token: Optional[str]) -> Optional[Person]:
        if not token:
            return None
        try:
            p = person_from_claims(self.verifier.verify(token))
        except Exception:
            return None
        at = self.deactivated.get(p.user_id)
        if at is not None and time.monotonic() - at < self.DEACTIVATED_FOR:
            return None
        return p

    def document(self, person: Person, write: bool = False) -> Optional[dict]:
        """Eve's access document for the person: cached briefly; for reading, the last answer is
        served for a while if Eve is unreachable (never wider than what they had); then it raises."""
        key = (person.user_id, person.org_id, person.acc_ver)
        now = time.monotonic()
        hit = self.docs.get(key)
        if hit and now - hit[0] < self.doc_ttl:
            return hit[1]
        try:
            doc = self.client.access_for(person.user_id, person.org_id)
        except EveUnavailable:
            if not write and hit and now - hit[0] < self.stale_ok:
                return hit[1]
            raise
        self.docs[key] = (now, doc)
        return doc

    @staticmethod
    def _raw_workspace(doc: dict, key: Optional[str]) -> Optional[dict]:
        if not key:
            return None
        for w in (doc or {}).get('workspaces') or []:
            # A company is named by its id (public_id) or its key (Yi.ncome's database name).
            if str(key).lower() in (str(w.get('key')).lower(), str(w.get('id')).lower() if w.get('id') else None):
                return w
        return None

    @classmethod
    def find_workspace(cls, doc: dict, key: Optional[str]) -> Optional[WorkspaceAccess]:
        w = cls._raw_workspace(doc, key)
        if w is None:
            return None
        sets = (doc or {}).get('feature_sets')
        # Eve sent feature sets but none for this company: no features there, never the role's.
        features = None if not isinstance(sets, dict) else tuple(sets.get(w.get('feature_set')) or ())
        return WorkspaceAccess(key=w['key'], level=w.get('level') or 'viewer', status=w.get('status') or 'ready',
                               app_role=w.get('app_role'), data_window=w.get('data_window'), features=features)

    @classmethod
    def pick_workspace(cls, person: Person, doc: dict, asked: Optional[str]):
        """(workspace, refusal) for a route that needs a company. Switch first: the token's company
        (tid); `asked` (what the request names, if anything) must be that same company. 3v3 staff
        may name any company in their document."""
        if person.platform_role == 'platform-admin':
            return cls.find_workspace(doc, asked or person.tid), None
        if not person.tid:
            if not (doc or {}).get('workspaces'):
                return None, Refusal(reasons.NO_COMPANY, 403, "You don't have a company yet. Set one up at https://3v3.ai.",
                                     'Set up a company at https://3v3.ai.')
            return None, Refusal(reasons.COMPANY_NOT_CHOSEN, 403, 'Choose a company in Yi.Suite to start.',
                                 'Choose a company in Yi.Suite.')
        mine = cls._raw_workspace(doc, person.tid)
        if asked and (mine is None or str(asked).lower() not in (str(mine.get('key')).lower(), str(mine.get('id')).lower())):
            other = cls._raw_workspace(doc, asked)
            name = (other or {}).get('name') or 'that company'
            return None, Refusal(reasons.COMPANY_NOT_CHOSEN, 403, f'Switch to {name} in Yi.Suite to work on it.',
                                 'Switch company in Yi.Suite.')
        return cls.find_workspace(doc, person.tid), None

    def decide(self, person: Optional[Person], keys, method: str, path: str, workspace_key: Optional[str] = None,
               workspace_required: bool = True, writes: Optional[bool] = None) -> Decision:
        """`writes`: the route creates or changes data (a lost feature's read-only refuses it,
        and so does Eve being down); by default the model's is_write decides."""
        keys = list(keys)
        if writes:
            method = 'POST'
        if person is None:
            return decide(None, None, keys, method, path, self.model)
        try:
            doc = self.document(person, write=self.model.is_write(method, path)) or {}
        except EveUnavailable:
            return Decision.no(Refusal(reasons.ACCESS_CHECK_UNAVAILABLE, 503,
                                       "Couldn't check your access, please try again in a minute.", 'Try again in a minute.'))
        person = Person(**{**person.__dict__, 'plan_lapsed_since': lapsed_since_from_document(doc)})
        if workspace_required:
            ws, refusal = self.pick_workspace(person, doc, workspace_key)
            if refusal is not None:
                d = Decision.no(refusal)
                self._count(person, keys, d)
                return d
        else:
            ws = self.find_workspace(doc, workspace_key)
        d = decide(person, ws, keys, method, path, self.model,
                   workspace_required=workspace_required, subscribe_url=self.subscribe_url)
        if d.code == reasons.PLAN_FEATURE and ws is not None:
            d = Decision.no(replace(d.refusal, extra={**d.refusal.extra, 'can_buy': self.can_buy(person, ws.key)}))
        self._count(person, keys, d)
        return d

    def can_buy(self, person: Person, workspace_key: str) -> bool:
        """May this person pay for the company (its payer's Owner)? Decides Buy vs "Ask your Owner"; False if unknown."""
        try:
            return bool((self.client.check(person.user_id, workspace_key) or {}).get('can_buy'))
        except Exception:
            return False

    def feature_state(self, person: Optional[Person], feature: str) -> str:
        """on, grace, read_only or off for the person's company (from the token)."""
        return feature_state(person.ent, feature, self.model) if person and person.ent else 'off'

    def _count(self, person: Person, keys, d: Decision) -> None:
        if not person.org_id or not keys:
            return
        with self._tally_lock:
            self.tally[(person.org_id, keys[0], 'allowed' if d.allowed else d.code)] += 1
        if self._report and time.monotonic() - self._last_flush > 60:
            self._last_flush = time.monotonic()
            threading.Thread(target=self.flush_decisions, daemon=True).start()

    def flush_decisions(self) -> None:
        """Send the counts so far to Eve (orgs only, no people); kept for the next try if Eve is down."""
        with self._tally_lock:
            batch, self.tally = self.tally, Counter()
        if not batch or not hasattr(self.client, 'report_decisions'):
            return
        rows = [{'org_id': o, 'feature': f, 'outcome': oc, 'count': n} for (o, f, oc), n in batch.items()]
        try:
            self.client.report_decisions(rows)
        except Exception:
            with self._tally_lock:
                self.tally.update(batch)

    def handle_event(self, body: bytes, signature: str, data: dict, event_id: Optional[str] = None) -> str:
        """'unauthorized' | 'duplicate' | 'applied'. `event_id`: the X-Yisuite-Event-Id header."""
        if not signature_ok(self.webhook_secret, body, signature):
            return 'unauthorized'
        if not self.dedupe.first_time(event_id or data.get('id')):
            return 'duplicate'
        if (data.get('topic') or data.get('type')) == 'user.deactivated':
            uid = (data.get('payload') or {}).get('user_id')
            if type(uid) is int:
                self.deactivated[uid] = time.monotonic()
                self.docs = {k: v for k, v in self.docs.items() if k[0] != uid}
            return 'applied'
        raw = (data.get('payload') or {}).get('org_ids')
        orgs = {o for o in raw if type(o) is int and o > 0} if isinstance(raw, list) else set()
        if orgs:    # access belongs to organizations: drop just the ones named
            self.docs = {k: v for k, v in self.docs.items() if k[1] not in orgs}
        else:       # none named: everyone's
            self.docs.clear()
        return 'applied'

    def redeem(self, code: str):
        """(http_status, body, token_or_None)."""
        if not code:
            return 400, {'success': False, 'error': 'code is required'}, None
        try:
            out = self.client.redeem(code)
        except EveUnavailable as e:
            return 503, {'success': False, 'error_code': 'EVE_UNAVAILABLE', 'error': str(e)}, None
        if not out or not out.get('token'):
            return 401, {'success': False, 'error_code': 'HANDOFF_REFUSED',
                         'error': 'The sign-in link was already used or has expired. Open the app again from 3v3.'}, None
        return 200, {'success': True}, out['token']
