"""Keyword retrieval (BM25) over approved SOPs and deterministic category evidence.

- `search()` backs the `search_sop` tool. It only ever sees approved SOPs.
- `evidence()` scores a tokenized letter's narrative against each *denial* SOP's text. It is
  secondary to an explicit CARC: the policy engine uses it to confirm a category when no CARC was
  parsed, and to catch a clear contradiction when one was; it never decides a category on its own.
- Pure Python, deterministic, no network or embeddings. Tokens like [[CLAIM_NUMBER_1]] and
  `<label>: <value>` header lines are ignored so identifiers and template text do not score.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

from ..phi.types import TOKEN_PATTERN
from .library import SOP, SOPKind

K1 = 1.5
B = 0.75
MAX_QUERY_CHARS = 2000

# Evidence thresholds (calibrated in tests on supplied + synthetic letters, never on runtime labels).
MIN_EVIDENCE_SCORE = 2.0
CONFLICT_RATIO = 0.8

_STOPWORDS = frozenset(
    """a an and are as at be because been before by for from has have if in into is it its of on or
    our that the their this to was were which with you your we us any all may e g eg not no do does
    please contact questions number document documents fictional created exercise take home neolytix
    sop applies when action route queue work step steps""".split()
)
_TOKEN = re.compile(TOKEN_PATTERN)
_LABEL_LINE = re.compile(r"(?m)^[ \t]*[A-Za-z][A-Za-z '#./()-]{0,40}:[^\n]*$")
_WORD = re.compile(r"[a-z]+")
_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n[ \t]*\n")  # sentence end or blank line; wrapped lines stay joined
# Generic denial wording (domain vocabulary, not letter-specific): a narrative sentence containing one
# of these *states* a denial reason. Sentences without it (identity, contact, boilerplate) are
# incidental and never count as a stated reason. The noun "denial" is excluded: it appears in headers.
_DENIAL_CUE = re.compile(
    r"\b(?:den(?:y|ied|ies)|reject(?:ed|ion)?|cannot\s+be\s+(?:paid|processed|covered)"
    r"|not\s+(?:be\s+)?(?:paid|payable|covered|eligible|obtained|on\s+file|supported|medically)"
    r"|does\s+not|did\s+not|was\s+not|were\s+not|no\s+(?:payment|authori[sz]ation|precertification|coverage)"
    r"|missing|absent|required|requires|invalid|incomplete|insufficient|expired|exceed(?:s|ed)?|beyond"
    r"|duplicate|previously\s+(?:paid|processed|received|submitted)|terminated|inactive|lapsed)\b",
    re.IGNORECASE,
)


def stem(word: str) -> str:
    """Small suffix stripper: enough to align necessary/necessity, denied/denies, filing/filed."""
    for suffix in ("izations", "ization", "ations", "ation", "ities", "ity", "ary", "aries",
                   "ing", "ied", "ies", "ed", "es", "s", "ly", "al"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            return word[: -len(suffix)]
    return word


_CODE = re.compile(r"(?:carc|reason\s+code|code)\s*[:#]?\s*(?:(?:co|pr|oa|pi|cr)-)?([a-z]?\d{1,3})\b")

_GROUP_CODE = re.compile(r"\b(?:co|pr|oa|pi|cr)-([a-z]?\d{1,3})\b")


def terms(text: str, codes: bool = False) -> list[str]:
    """Stemmed content words. With `codes=True`, CARC references become distinct terms
    (`carc_197`) so a code query finds its SOP; evidence scoring keeps codes out so that it
    stays independent of the parsed CARC."""
    text = _TOKEN.sub(" ", text).casefold()
    out = [stem(w) for w in _WORD.findall(text) if w not in _STOPWORDS and len(w) > 1]
    if codes:
        out += [f"carc_{c}" for c in _CODE.findall(text) + _GROUP_CODE.findall(text)]
    return out


def letter_reason_text(tokenized: str) -> str:
    """Drop `label: value` header lines; keep narrative (the denial reason)."""
    return _LABEL_LINE.sub(" ", tokenized)


@dataclass(frozen=True)
class SearchHit:
    sop_id: str
    title: str
    score: float
    kind: SOPKind
    category: str | None
    action: str | None
    text: str = field(repr=False)


@dataclass(frozen=True)
class Evidence:
    scores: dict[str, float]
    top_category: str | None
    runner_up: str | None
    margin: float          # top / runner-up (inf if no runner-up)
    strong: bool           # top clears MIN_EVIDENCE_SCORE and no conflict
    conflict: bool         # a second category scores close to the top
    # Per-category scores of each narrative sentence that states a denial reason (see _DENIAL_CUE).
    stated: tuple[dict[str, float], ...] = ()

    def supports(self, category: str) -> bool:
        return self.strong and self.top_category == category

    def clearly_favours_other_than(self, category: str) -> bool:
        """The narrative points *clearly* away from `category`: another category is on top, clears the
        evidence floor, and `category` does not come close (below CONFLICT_RATIO of the top). A close
        call is ambiguity, not contradiction."""
        if self.top_category is None or self.top_category == category:
            return False
        top = self.scores.get(self.top_category, 0.0)
        return top >= MIN_EVIDENCE_SCORE and self.scores.get(category, 0.0) < CONFLICT_RATIO * top

    def states_reason_for(self, category: str) -> bool:
        """Some sentence that states a denial reason is clearly about `category`."""
        for scores in self.stated:
            top_category, top = max(scores.items(), key=lambda kv: (kv[1], kv[0]))
            if top_category == category and top >= MIN_EVIDENCE_SCORE:
                return True
        return False

    def backed_rival(self, category: str) -> str | None:
        """A different category that scores close to (or above) `category` overall *and* is the subject of
        a sentence stating a denial reason. Both signals must agree: a close score from incidental words, or
        one noisy sentence, is not enough. Returns the rival category or None."""
        own = self.scores.get(category, 0.0)
        for other, score in sorted(self.scores.items(), key=lambda kv: (-kv[1], kv[0])):
            if other == category or score < MIN_EVIDENCE_SCORE or score < CONFLICT_RATIO * own:
                continue
            if self.states_reason_for(other):
                return other
        return None


class Retriever:
    def __init__(self, sops: tuple[SOP, ...]):
        self._sops = sops
        self._docs = [Counter(terms(f"{s.title}\n{s.body}", codes=True)) for s in sops]
        self._lengths = [sum(d.values()) for d in self._docs]
        self._avg = sum(self._lengths) / max(len(self._lengths), 1)
        n = len(sops)
        df = Counter(t for d in self._docs for t in d)
        self._idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def _score(self, query_terms: list[str], i: int) -> float:
        doc, length, score = self._docs[i], self._lengths[i], 0.0
        for term in set(query_terms):
            tf = doc.get(term, 0)
            if tf:
                idf = self._idf.get(term, 0.0)
                score += idf * tf * (K1 + 1) / (tf + K1 * (1 - B + B * length / self._avg))
        return score

    def search(self, query: str, k: int = 3) -> list[SearchHit]:
        if not isinstance(query, str):
            return []
        q = terms(query[:MAX_QUERY_CHARS], codes=True)
        if not q:
            return []
        ranked = sorted(((self._score(q, i), i) for i in range(len(self._sops))), key=lambda p: (-p[0], p[1]))
        hits = []
        for score, i in ranked[: max(1, min(k, 5))]:
            if score <= 0:
                continue
            s = self._sops[i]
            hits.append(SearchHit(s.sop_id, s.title, round(score, 4), s.kind, s.category, s.action, s.body))
        return hits

    def _category_scores(self, q: list[str]) -> dict[str, float]:
        return {s.category: round(self._score(q, i), 4)
                for i, s in enumerate(self._sops) if s.kind is SOPKind.DENIAL and s.category}

    def evidence(self, tokenized_letter: str) -> Evidence:
        narrative = letter_reason_text(tokenized_letter)[:MAX_QUERY_CHARS * 4]
        scores = self._category_scores(terms(narrative))
        stated = tuple(sc for sentence in _SENTENCE.split(narrative)
                       if _DENIAL_CUE.search(sentence) and (sc := self._category_scores(terms(sentence)))
                       and max(sc.values()) > 0)
        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        top, top_score = ranked[0] if ranked else (None, 0.0)
        second, second_score = ranked[1] if len(ranked) > 1 else (None, 0.0)
        margin = math.inf if second_score <= 0 else round(top_score / second_score, 3)
        conflict = top_score >= MIN_EVIDENCE_SCORE and second_score >= CONFLICT_RATIO * top_score
        strong = top_score >= MIN_EVIDENCE_SCORE and not conflict
        return Evidence(scores, top if top_score > 0 else None, second, margin, strong, conflict, stated)
