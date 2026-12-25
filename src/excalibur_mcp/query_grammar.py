"""Unified boolean query grammar for Nostr and X conversation search.

The patron writes one clause. X still receives that clause (explicit ``AND``
becomes a space, which is X's implicit AND). Nostr parses the same clause,
fetches candidate notes from the positive leaves, and keeps a note only when
the boolean AST matches its content and ``t`` tags.

Supported syntax, case-insensitive matching:

* ``"quoted phrases"``
* ``OR``
* implicit AND (a space) and explicit ``AND``
* ``(parentheses)`` grouping
* ``-term`` / ``-"excluded phrase"`` / ``-#tag`` / ``-(group)``
* ``#hashtags``
* plain terms

X-only operators such as ``lang:en``, ``-is:retweet`` and ``-from:123`` are
dropped on Nostr so a saved X query can run on either channel.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# X-only ``operator:value`` forms. Restricted to names X actually uses so a
# URL (``https://…``) stays a search term on Nostr. Quoted values stay inside
# the operator so ``from:"some user"`` is one token.
_X_OPERATORS = (
    "lang|is|from|to|url|has|since|until|since_time|until_time|since_id|max_id|"
    "conversation_id|min_retweets|min_faves|min_replies|retweets_of|filter|list|"
    "place|place_country|point_radius|bounding_box|entity|bio|bio_name|"
    "bio_location|followers_count|following_count|listed_count|statuses_count|"
    "verified|card_name|card_domain|source"
)
_OPERATOR_RE = re.compile(
    rf"-?(?:{_X_OPERATORS}):(?:\"[^\"]*\"|\S+)",
    re.IGNORECASE,
)
_HASHTAG_RE = re.compile(r"#([A-Za-z0-9_]{1,64})")
_TERM_RE = re.compile(r"[^\s()]+")


@dataclass(frozen=True)
class Term:
    """A plain word, a quoted phrase, or a hashtag (stored without ``#``)."""

    value: str
    kind: str  # "term" | "phrase" | "hashtag"


@dataclass(frozen=True)
class Not:
    child: Node


@dataclass(frozen=True)
class And:
    children: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    children: tuple[Node, ...]


@dataclass(frozen=True)
class MatchAll:
    """Empty query, or a query that was only X-only operators."""


Node = Term | Not | And | Or | MatchAll


@dataclass(frozen=True)
class _Tok:
    kind: str
    value: str = ""


def parse(query: str) -> Node:
    """Parse ``query`` into an AST. Malformed input is repaired, never raised."""
    tokens = _tokenize(query or "")
    if not tokens:
        return MatchAll()
    parser = _Parser(tokens)
    node = parser.parse_or()
    return node if node is not None else MatchAll()


def matches(query: str, text: str, tags: list[str] | None = None) -> bool:
    """True when the note's content and ``t`` tags satisfy ``query``."""
    return evaluate(parse(query), text, tags or [])


def evaluate(node: Node, text: str, tags: list[str]) -> bool:
    hay = (text or "").lower()
    tagset = {t.lower().lstrip("#") for t in tags if t}
    return _eval(node, hay, tagset)


def positive_terms(query: str) -> list[str]:
    """Positive leaves, phrases kept intact, for NIP-50 ``search`` strings."""
    out: list[str] = []
    for leaf in _positive_leaves(parse(query)):
        if leaf.value not in out:
            out.append(leaf.value)
    return out


def positive_hashtags(query: str) -> list[str]:
    """Hashtags that appear un-negated, lowercased, without ``#``."""
    tags: list[str] = []
    for leaf in _positive_leaves(parse(query)):
        if leaf.kind == "hashtag" and leaf.value not in tags:
            tags.append(leaf.value)
    return tags


def nip50_search(query: str) -> str:
    """A NIP-50 ``search`` string built from the query's positive leaves."""
    parts: list[str] = []
    for leaf in _positive_leaves(parse(query)):
        if leaf.kind == "phrase":
            parts.append(f'"{leaf.value}"')
        elif leaf.kind == "hashtag":
            parts.append(f"#{leaf.value}")
        else:
            parts.append(leaf.value)
    return " ".join(parts)


def to_x_search(query: str) -> str:
    """Rewrite explicit ``AND`` to a space so X sees its implicit AND.

    Quoted ``"AND"`` and X-only operators stay as the patron wrote them.
    """
    tokens = _tokenize(query or "", keep_operators=True)
    if not tokens:
        return (query or "").strip()
    out: list[str] = []
    for tok in tokens:
        if tok.kind == "AND":
            continue
        if tok.kind == "OR":
            out.append("OR")
        elif tok.kind == "LPAREN":
            out.append("(")
        elif tok.kind == "RPAREN":
            out.append(")")
        elif tok.kind == "NOT":
            out.append("-")
        elif tok.kind == "PHRASE":
            out.append(f'"{tok.value}"')
        elif tok.kind == "HASHTAG":
            out.append(f"#{tok.value}")
        elif tok.kind == "OP":
            out.append(tok.value)
        else:
            out.append(tok.value)
    # Glue a leading minus onto the following token: ``- frost`` → ``-frost``.
    glued: list[str] = []
    i = 0
    while i < len(out):
        if out[i] == "-" and i + 1 < len(out) and out[i + 1] not in ("OR",):
            glued.append("-" + out[i + 1])
            i += 2
            continue
        glued.append(out[i])
        i += 1
    return " ".join(glued).replace("( ", "(").replace(" )", ")").replace("- (", "-(")


def _eval(node: Node, hay: str, tagset: set[str]) -> bool:
    if isinstance(node, MatchAll):
        return True
    if isinstance(node, Term):
        return _term_matches(node, hay, tagset)
    if isinstance(node, Not):
        return not _eval(node.child, hay, tagset)
    if isinstance(node, And):
        return all(_eval(child, hay, tagset) for child in node.children)
    if isinstance(node, Or):
        return any(_eval(child, hay, tagset) for child in node.children)
    return False


def _term_matches(term: Term, hay: str, tagset: set[str]) -> bool:
    needle = term.value.lower()
    if not needle:
        return True
    if term.kind == "hashtag":
        return needle in tagset or f"#{needle}" in hay
    return needle in hay


def _positive_leaves(node: Node) -> list[Term]:
    out: list[Term] = []
    _collect_positive_leaves(node, out, negated=False)
    return out


def _collect_positive_leaves(node: Node, out: list[Term], *, negated: bool) -> None:
    if isinstance(node, MatchAll):
        return
    if isinstance(node, Not):
        _collect_positive_leaves(node.child, out, negated=not negated)
        return
    if isinstance(node, (And, Or)):
        for child in node.children:
            _collect_positive_leaves(child, out, negated=negated)
        return
    if isinstance(node, Term) and not negated:
        out.append(node)


def _tokenize(query: str, *, keep_operators: bool = False) -> list[_Tok]:
    text = query or ""
    tokens: list[_Tok] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "(":
            tokens.append(_Tok("LPAREN"))
            i += 1
            continue
        if ch == ")":
            tokens.append(_Tok("RPAREN"))
            i += 1
            continue
        if ch == '"':
            phrase, i = _read_quoted(text, i + 1)
            tokens.append(_Tok("PHRASE", phrase))
            continue
        if ch == "-":
            # ``-is:retweet`` / ``-from:123`` — drop the whole operator on Nostr.
            op = _OPERATOR_RE.match(text, i)
            if op:
                if keep_operators:
                    tokens.append(_Tok("OP", op.group(0)))
                i = op.end()
                continue
            tokens.append(_Tok("NOT"))
            i += 1
            continue
        op = _OPERATOR_RE.match(text, i)
        if op and ":" in op.group(0):
            if keep_operators:
                tokens.append(_Tok("OP", op.group(0)))
            i = op.end()
            continue
        if ch == "#":
            m = _HASHTAG_RE.match(text, i)
            if m:
                tokens.append(_Tok("HASHTAG", m.group(1)))
                i = m.end()
                continue
        m = _TERM_RE.match(text, i)
        if not m:
            i += 1
            continue
        raw = m.group(0)
        i = m.end()
        upper = raw.upper()
        if upper == "OR":
            tokens.append(_Tok("OR"))
        elif upper == "AND":
            tokens.append(_Tok("AND"))
        else:
            # A trailing quote fragment or punctuation stays part of the term
            # only when it is not a grouping character (already handled).
            tokens.append(_Tok("TERM", raw.strip('"')))
    return tokens


def _read_quoted(text: str, start: int) -> tuple[str, int]:
    end = text.find('"', start)
    if end < 0:
        return text[start:], len(text)
    return text[start:end], end + 1


class _Parser:
    def __init__(self, tokens: list[_Tok]):
        self.tokens = tokens
        self.i = 0

    def peek(self) -> _Tok | None:
        return self.tokens[self.i] if self.i < len(self.tokens) else None

    def take(self) -> _Tok | None:
        tok = self.peek()
        if tok is not None:
            self.i += 1
        return tok

    def parse_or(self) -> Node | None:
        left = self.parse_and()
        parts: list[Node] = []
        if left is not None:
            parts.append(left)
        while self.peek() and self.peek().kind == "OR":
            self.take()
            right = self.parse_and()
            if right is not None:
                parts.append(right)
        return _join(Or, parts)

    def parse_and(self) -> Node | None:
        left = self.parse_unary()
        parts: list[Node] = []
        if left is not None:
            parts.append(left)
        while True:
            tok = self.peek()
            if tok is None or tok.kind in ("OR", "RPAREN"):
                break
            if tok.kind == "AND":
                self.take()
                right = self.parse_unary()
                if right is not None:
                    parts.append(right)
                continue
            # Implicit AND: the next token starts another unary.
            right = self.parse_unary()
            if right is None:
                break
            parts.append(right)
        return _join(And, parts)

    def parse_unary(self) -> Node | None:
        tok = self.peek()
        if tok is None:
            return None
        if tok.kind == "NOT":
            self.take()
            child = self.parse_unary()
            return Not(child) if child is not None else None
        return self.parse_primary()

    def parse_primary(self) -> Node | None:
        tok = self.peek()
        if tok is None:
            return None
        if tok.kind == "LPAREN":
            self.take()
            inner = self.parse_or()
            if self.peek() and self.peek().kind == "RPAREN":
                self.take()
            return inner
        if tok.kind == "RPAREN":
            return None
        if tok.kind in ("OR", "AND"):
            self.take()
            return None
        self.take()
        if tok.kind == "PHRASE":
            return Term(tok.value, "phrase")
        if tok.kind == "HASHTAG":
            return Term(tok.value.lower(), "hashtag")
        if tok.kind == "TERM":
            return Term(tok.value, "term")
        return None


def _join(cls: type[And] | type[Or], parts: list[Node]) -> Node | None:
    if not parts:
        return None
    if len(parts) == 1:
        return parts[0]
    return cls(tuple(parts))
