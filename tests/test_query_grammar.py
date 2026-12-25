"""Unified boolean query grammar: parse, evaluate, fetch leaves, X rewrite."""

from __future__ import annotations

import pytest

from excalibur_mcp import query_grammar as qg

GROWER = '("growing degree days" OR "frost date" OR "last frost")'
MCP = '("MCP server" OR "MCP tool") (monetize OR monetization)'


def test_quoted_phrase_and_plain_term():
    assert qg.matches('"growing degree days"', "When do growing degree days start?", [])
    assert not qg.matches('"growing degree days"', "growing season", [])
    assert qg.matches("MCP", "how do I run an mcp server?", [])
    assert not qg.matches("MCP", "unrelated weather", [])


def test_or_matches_either_side():
    q = '"frost date" OR "last frost"'
    assert qg.matches(q, "when is the last frost here?", [])
    assert qg.matches(q, "frost date is late this year", [])
    assert not qg.matches(q, "tomato blight", [])


def test_implicit_and_explicit_and():
    assert qg.matches("MCP monetize", "monetize this MCP server", [])
    assert qg.matches("MCP AND monetize", "monetize this MCP server", [])
    assert not qg.matches("MCP AND monetize", "MCP server docs", [])
    assert not qg.matches("MCP monetize", "how to monetize a blog", [])


def test_nested_parentheses_and_precedence():
    # OR binds looser than AND: a OR b c  ==  a OR (b AND c)
    assert qg.matches("alpha OR beta gamma", "alpha only", [])
    assert qg.matches("alpha OR beta gamma", "beta and gamma together", [])
    assert not qg.matches("alpha OR beta gamma", "beta only", [])
    # Grouping overrides: (a OR b) c
    grouped = "(alpha OR beta) gamma"
    assert qg.matches(grouped, "beta plus gamma", [])
    assert not qg.matches(grouped, "alpha only", [])
    # Nested
    nested = '(("MCP server" OR "MCP tool") (monetize OR billing))'
    assert qg.matches(nested, "how do I monetize an MCP server?", [])
    assert not qg.matches(nested, "MCP server documentation", [])
    assert qg.matches(MCP, "MCP tool monetization ideas", [])
    assert not qg.matches(MCP, "MCP tool documentation", [])


def test_grower_or_group():
    assert qg.matches(GROWER, "what is a growing degree days chart?", [])
    assert qg.matches(GROWER, "last frost in zone 6?", [])
    assert not qg.matches(GROWER, "best tomato fertilizer", [])


def test_negation_term_phrase_and_group():
    assert qg.matches("MCP -airdrop", "MCP server hosting", [])
    assert not qg.matches("MCP -airdrop", "MCP airdrop soon", [])
    assert qg.matches('MCP -"free trial"', "MCP server hosting", [])
    assert not qg.matches('MCP -"free trial"', "MCP free trial inside", [])
    assert qg.matches("MCP -(spam OR giveaway)", "MCP server", [])
    assert not qg.matches("MCP -(spam OR giveaway)", "MCP giveaway", [])


def test_hashtags_match_content_or_t_tags():
    assert qg.matches("#bitcoin", "gm", ["bitcoin"])
    assert qg.matches("#bitcoin", "loving #Bitcoin today", [])
    assert not qg.matches("#bitcoin", "ethereum only", ["ethereum"])
    assert qg.matches("#lightning invoice", "need a lightning invoice", ["lightning"])
    assert not qg.matches("#lightning invoice", "need an invoice", [])


def test_negated_hashtag():
    assert qg.matches("invoice -#spam", "lightning invoice", ["lightning"])
    assert not qg.matches("invoice -#spam", "lightning invoice", ["spam"])


def test_x_operators_are_ignored_on_nostr():
    q = '("MCP server" OR "MCP tool") lang:en -is:retweet -from:12345'
    assert qg.matches(q, "anyone running an MCP server?", [])
    assert qg.matches(q, "MCP tool recommendations", [])
    assert not qg.matches(q, "unrelated note", [])
    # Operator-only query matches every note rather than none.
    assert qg.matches("lang:en -is:retweet", "anything at all", [])


def test_url_is_not_treated_as_an_x_operator():
    assert qg.matches("https://example.com/mcp", "see https://example.com/mcp for docs", [])


def test_positive_leaves_drive_relay_fetch():
    q = '("MCP server" OR "MCP tool") (monetize OR monetization) -airdrop lang:en'
    terms = qg.positive_terms(q)
    assert "MCP server" in terms
    assert "MCP tool" in terms
    assert "monetize" in terms
    assert "monetization" in terms
    assert "airdrop" not in terms
    search = qg.nip50_search(q)
    assert '"MCP server"' in search
    assert "airdrop" not in search
    assert qg.positive_hashtags("#frost OR #gdd -#spam") == ["frost", "gdd"]


def test_to_x_search_rewrites_explicit_and_keeps_x_syntax():
    rewritten = qg.to_x_search('("MCP server" OR "MCP tool") AND monetize -is:retweet lang:en')
    assert " AND " not in f" {rewritten} "
    assert "OR" in rewritten
    assert '"MCP server"' in rewritten
    assert "-is:retweet" in rewritten
    assert "lang:en" in rewritten
    # Quoted AND stays a phrase.
    assert '"AND"' in qg.to_x_search('"AND" MCP')


def test_malformed_query_does_not_raise():
    assert qg.matches('"unclosed phrase', "unclosed phrase here", [])
    assert qg.matches("(MCP OR tool", "MCP server", [])
    qg.parse("))) OR ((")
    qg.parse("")


@pytest.mark.parametrize(
    "query,text,ok",
    [
        ("foo OR bar baz", "foo", True),
        ("foo OR bar baz", "bar baz", True),
        ("foo OR bar baz", "bar", False),
        ("(foo OR bar) baz", "foo baz", True),
        ("(foo OR bar) baz", "foo", False),
    ],
)
def test_or_and_precedence_table(query, text, ok):
    assert qg.matches(query, text, []) is ok
