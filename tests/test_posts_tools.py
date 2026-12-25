"""Posts CRUD tool-handler tests — validation, idempotency, not-found refunds.

The handlers sit above the SQL layer (``db.posts``) and the billing decorator.
We fake both: ``posts_db`` is patched per test, and ``runtime`` is a stub whose
``rollback_debit`` records refunds. These tests assert the contract's money
rules — a repeated client_req_id or a missing post must never leave the patron
charged.
"""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from excalibur_mcp.tools import posts as posts_tools

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"
PID = "11111111-1111-1111-1111-111111111111"
TOOL = "tool-uuid"


def _runtime() -> SimpleNamespace:
    return SimpleNamespace(rollback_debit=AsyncMock())


# -- validation (raises → decorator refunds + tool_input_invalid) ------------

@pytest.mark.asyncio
async def test_create_rejects_empty_doc():
    with pytest.raises(ValueError):
        await posts_tools.create(
            _runtime(), TOOL, doc={}, text_cache="", publish_at=None,
            recurrence=None, cease_at=None, status="draft", client_req_id="", npub=NPUB,
        )


@pytest.mark.asyncio
async def test_create_rejects_bad_status():
    with pytest.raises(ValueError):
        await posts_tools.create(
            _runtime(), TOOL, doc={"blocks": []}, text_cache="", publish_at=None,
            recurrence=None, cease_at=None, status="posted", client_req_id="", npub=NPUB,
        )


# -- "sent" is a valid terminal status on both create and patch (Post It) -----

@pytest.mark.asyncio
async def test_create_accepts_sent_status():
    with patch.object(posts_tools.posts_db, "create_post",
                      new=AsyncMock(return_value={"post_id": PID, "status": "sent"})):
        out = await posts_tools.create(
            _runtime(), TOOL, doc={"blocks": []}, text_cache="hi", publish_at=None,
            recurrence=None, cease_at=None, status="sent", client_req_id="", npub=NPUB,
        )
    assert out.get("post_id") == PID


@pytest.mark.asyncio
async def test_update_accepts_sent_status():
    with patch.object(posts_tools.posts_db, "update_post",
                      new=AsyncMock(return_value={"post_id": PID, "status": "sent"})):
        out = await posts_tools.update(
            _runtime(), TOOL, post_id=PID, patch={"status": "sent"},
            text_cache="hi", client_req_id="", npub=NPUB,
        )
    assert out.get("status") == "sent"


@pytest.mark.asyncio
async def test_create_scheduled_requires_publish_at():
    with pytest.raises(ValueError):
        await posts_tools.create(
            _runtime(), TOOL, doc={"blocks": []}, text_cache="", publish_at=None,
            recurrence=None, cease_at=None, status="scheduled", client_req_id="", npub=NPUB,
        )


@pytest.mark.asyncio
async def test_create_rejects_bad_recurrence_freq():
    with pytest.raises(ValueError):
        await posts_tools.create(
            _runtime(), TOOL, doc={"blocks": []}, text_cache="", publish_at="2026-07-01T00:00:00+00:00",
            recurrence={"freq": "yearly", "interval": 1}, cease_at=None,
            status="scheduled", client_req_id="", npub=NPUB,
        )


def test_clean_title_trims_blanks_to_none_and_bounds_length():
    assert posts_tools._clean_title("  Launch Teaser  ") == "Launch Teaser"
    assert posts_tools._clean_title("") is None       # blank -> NULL (no title)
    assert posts_tools._clean_title("   ") is None     # whitespace-only -> NULL
    assert posts_tools._clean_title(None) is None
    with pytest.raises(ValueError):
        posts_tools._clean_title("x" * (posts_tools._TITLE_MAX + 1))
    with pytest.raises(ValueError):
        posts_tools._clean_title(123)  # non-string


def test_validate_recurrence_accepts_weekdays_rejects_yearly():
    # "weekdays" (every Mon-Fri, skip weekends) is a first-class cadence.
    posts_tools._validate_recurrence({"freq": "weekdays", "interval": 1})
    for freq in ("daily", "weekly", "monthly"):
        posts_tools._validate_recurrence({"freq": freq, "interval": 2})
    with pytest.raises(ValueError):
        posts_tools._validate_recurrence({"freq": "yearly", "interval": 1})


@pytest.mark.asyncio
async def test_list_rejects_invalid_regex_search():
    with pytest.raises(ValueError):
        await posts_tools.list_(
            _runtime(), TOOL, status="", sort_col="created", sort_dir="desc",
            page=0, page_size=25, npub=NPUB, search="(",  # unbalanced → re.error
        )


@pytest.mark.asyncio
async def test_list_threads_search_and_dates_to_db():
    with patch.object(posts_tools.posts_db, "list_posts",
                      new=AsyncMock(return_value={"posts": [], "total": 0, "page": 0, "page_size": 25})) as lp:
        await posts_tools.list_(
            _runtime(), TOOL, status="", sort_col="created", sort_dir="desc",
            page=0, page_size=25, npub=NPUB,
            search="he.lo", date_from="2026-06-01", date_to="2026-06-30", date_field="scheduled",
        )
    kw = lp.await_args.kwargs
    assert kw["search"] == "he.lo"  # validated + passed
    assert kw["date_from"] == "2026-06-01" and kw["date_to"] == "2026-06-30"
    assert kw["date_field"] == "scheduled"


@pytest.mark.asyncio
async def test_list_threads_channels_to_db():
    with patch.object(posts_tools.posts_db, "list_posts",
                      new=AsyncMock(return_value={"posts": [], "total": 0, "page": 0, "page_size": 25})) as lp:
        await posts_tools.list_(
            _runtime(), TOOL, status="", sort_col="created", sort_dir="desc",
            page=0, page_size=25, npub=NPUB, channels="nostr",
        )
    assert lp.await_args.kwargs["channels"] == "nostr"


@pytest.mark.asyncio
async def test_list_threads_sent_hour_and_time_zone_to_db():
    """#506 — chart deep-link hour filter reaches the DB layer."""
    with patch.object(posts_tools.posts_db, "list_posts",
                      new=AsyncMock(return_value={"posts": [], "total": 0, "page": 0, "page_size": 25})) as lp:
        await posts_tools.list_(
            _runtime(), TOOL, status="", sort_col="created", sort_dir="desc",
            page=0, page_size=25, npub=NPUB,
            sent_hour=14, time_zone="America/New_York",
        )
    kw = lp.await_args.kwargs
    assert kw["sent_hour"] == 14
    assert kw["time_zone"] == "America/New_York"


@pytest.mark.asyncio
async def test_get_rejects_non_uuid():
    with pytest.raises(ValueError):
        await posts_tools.get(_runtime(), TOOL, post_id="not-a-uuid", npub=NPUB)


@pytest.mark.asyncio
async def test_get_surfaces_tweet_url():
    row = {"post_id": PID, "npub": NPUB, "status": "sent", "doc": {"blocks": []},
           "text_cache": "hi", "publish_at": None, "recurrence": None,
           "cease_at": None, "last_sent_at": "2026-06-21T14:39:24+00:00",
           "tweet_url": "https://x.com/i/status/123",
           "created_at": "c", "updated_at": "u"}
    with patch.object(posts_tools.posts_db, "get_post", AsyncMock(return_value=row)):
        out = await posts_tools.get(_runtime(), TOOL, post_id=PID, npub=NPUB)
    assert out["tweet_url"] == "https://x.com/i/status/123"
    assert out["status"] == "sent"


@pytest.mark.asyncio
async def test_update_rejects_unknown_patch_key():
    with pytest.raises(ValueError):
        await posts_tools.update(
            _runtime(), TOOL, post_id=PID, patch={"npub": "x"}, text_cache="",
            client_req_id="", npub=NPUB,
        )


# -- create idempotency ------------------------------------------------------

@pytest.mark.asyncio
async def test_create_idempotent_returns_prior_and_refunds():
    rt = _runtime()
    prior = {"post_id": PID, "status": "draft", "created_at": "2026-06-19T00:00:00+00:00"}
    with patch.object(posts_tools.posts_db, "find_by_req_id", AsyncMock(return_value=prior)), \
         patch.object(posts_tools.posts_db, "create_post", AsyncMock()) as create_mock:
        out = await posts_tools.create(
            rt, TOOL, doc={"blocks": []}, text_cache="hi", publish_at=None,
            recurrence=None, cease_at=None, status="draft", client_req_id="req-1", npub=NPUB,
        )
    assert out["post_id"] == PID and out["idempotent"] is True
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)
    create_mock.assert_not_called()  # no second insert


@pytest.mark.asyncio
async def test_create_fresh_inserts_and_does_not_refund():
    rt = _runtime()
    row = {"post_id": PID, "status": "draft", "created_at": "2026-06-19T00:00:00+00:00"}
    with patch.object(posts_tools.posts_db, "find_by_req_id", AsyncMock(return_value=None)), \
         patch.object(posts_tools.posts_db, "create_post", AsyncMock(return_value=row)):
        out = await posts_tools.create(
            rt, TOOL, doc={"blocks": []}, text_cache="hi", publish_at=None,
            recurrence=None, cease_at=None, status="draft", client_req_id="req-1", npub=NPUB,
        )
    assert out == {"post_id": PID, "status": "draft", "created_at": "2026-06-19T00:00:00+00:00"}
    rt.rollback_debit.assert_not_awaited()


# -- update idempotency + not-found ------------------------------------------

@pytest.mark.asyncio
async def test_update_idempotent_repeat_refunds_and_noops():
    rt = _runtime()
    cur = {"status": "scheduled", "updated_at": "2026-06-19T01:00:00+00:00"}
    with patch.object(posts_tools.posts_db, "current_req_id", AsyncMock(return_value="req-9")), \
         patch.object(posts_tools.posts_db, "get_post", AsyncMock(return_value=cur)), \
         patch.object(posts_tools.posts_db, "update_post", AsyncMock()) as upd:
        out = await posts_tools.update(
            rt, TOOL, post_id=PID, patch={"status": "scheduled"}, text_cache="",
            client_req_id="req-9", npub=NPUB,
        )
    assert out["idempotent"] is True and out["status"] == "scheduled"
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)
    upd.assert_not_called()


@pytest.mark.asyncio
async def test_update_not_found_refunds():
    rt = _runtime()
    with patch.object(posts_tools.posts_db, "current_req_id", AsyncMock(return_value=None)), \
         patch.object(posts_tools.posts_db, "get_post", AsyncMock(return_value=None)), \
         patch.object(posts_tools.posts_db, "update_post", AsyncMock(return_value=None)):
        out = await posts_tools.update(
            rt, TOOL, post_id=PID, patch={"status": "draft"}, text_cache="",
            client_req_id="", npub=NPUB,
        )
    assert out["error_code"] == "post_not_found"
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


@pytest.mark.asyncio
async def test_soft_delete_not_found_refunds():
    rt = _runtime()
    with patch.object(posts_tools.posts_db, "soft_delete", AsyncMock(return_value=None)):
        out = await posts_tools.delete(rt, TOOL, post_id=PID, hard=False, npub=NPUB)
    assert out["error_code"] == "post_not_found"
    rt.rollback_debit.assert_awaited_once_with(TOOL, NPUB)


@pytest.mark.asyncio
async def test_soft_delete_ok():
    rt = _runtime()
    sd = AsyncMock(return_value={"post_id": PID, "status": "archived", "prior_status": "scheduled"})
    with patch.object(posts_tools.posts_db, "soft_delete", sd):
        out = await posts_tools.delete(rt, TOOL, post_id=PID, hard=False, npub=NPUB,
                                       reason="  owner retired it  ")
    assert out == {"post_id": PID, "status": "archived", "prior_status": "scheduled"}
    sd.assert_awaited_once_with(NPUB, PID, "owner retired it")
    rt.rollback_debit.assert_not_awaited()


@pytest.mark.asyncio
async def test_soft_delete_rejects_an_overlong_reason():
    with pytest.raises(ValueError):
        await posts_tools.delete(_runtime(), TOOL, post_id=PID, hard=False, npub=NPUB,
                                 reason="x" * 501)


# -- Archive has one door; Restore rejoins the post's own rhythm --------------

@pytest.mark.asyncio
async def test_update_refuses_to_archive_and_names_delete_post():
    with pytest.raises(ValueError, match="delete_post"):
        await posts_tools.update(
            _runtime(), TOOL, post_id=PID, patch={"status": "archived"}, text_cache="",
            client_req_id="", npub=NPUB,
        )


def _archived(publish_at, recurrence, cease_at=None):
    return {"post_id": PID, "status": "archived", "publish_at": publish_at,
            "recurrence": recurrence, "cease_at": cease_at}


async def _restore(row, patch_in):
    upd = AsyncMock(return_value={"post_id": PID, "status": patch_in["status"], "updated_at": ""})
    with patch.object(posts_tools.posts_db, "get_post", AsyncMock(return_value=row)), \
         patch.object(posts_tools.posts_db, "update_post", upd):
        await posts_tools.update(_runtime(), TOOL, post_id=PID, patch=patch_in,
                                 text_cache="", client_req_id="", npub=NPUB)
    return upd.await_args.args[2]


@pytest.mark.asyncio
async def test_restore_moves_a_stale_recurring_slot_to_its_next_future_one():
    # Archived on a 402 a week ago: restoring as-is would fire on the next tick.
    week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).replace(hour=10, minute=0, second=0,
                                                                        microsecond=0)
    sent = await _restore(_archived(week_ago.isoformat(), {"freq": "daily", "interval": 1}),
                          {"status": "draft"})
    nxt = datetime.fromisoformat(sent["publish_at"])
    assert nxt > datetime.now(timezone.utc)
    assert (nxt.hour, nxt.minute) == (10, 0)


@pytest.mark.asyncio
async def test_restore_keeps_a_one_off_time_and_an_explicit_time():
    one_off = await _restore(_archived("2020-10-13T10:00:00+00:00", None), {"status": "draft"})
    assert "publish_at" not in one_off
    named = await _restore(_archived("2020-10-13T10:00:00+00:00", {"freq": "daily"}),
                           {"status": "draft", "publish_at": "2030-01-01T09:00:00+00:00"})
    assert named["publish_at"] == "2030-01-01T09:00:00+00:00"


@pytest.mark.asyncio
async def test_resuming_a_paused_post_waits_for_its_next_slot():
    # Paused on X's 402 a week ago: resuming as-is would fire on the next tick.
    week_ago = (datetime.now(timezone.utc) - timedelta(days=7)).replace(hour=15, minute=0, second=0,
                                                                        microsecond=0)
    row = {**_archived(week_ago.isoformat(), {"freq": "weekly", "interval": 1}), "status": "paused"}
    resumed = await _restore(row, {"status": "scheduled"})
    nxt = datetime.fromisoformat(resumed["publish_at"])
    assert nxt > datetime.now(timezone.utc)
    assert (nxt.weekday(), nxt.hour) == (week_ago.weekday(), 15)


@pytest.mark.asyncio
async def test_restore_leaves_a_live_post_alone():
    row = {**_archived("2020-10-13T10:00:00+00:00", {"freq": "daily"}), "status": "scheduled"}
    resumed = await _restore(row, {"status": "scheduled"})
    assert "publish_at" not in resumed


# -- doc schema is documented inline (issue #235) ----------------------------

def test_create_post_docstring_documents_block_schema():
    """A patron with no prior post must learn the ``doc`` shape from the
    docstring alone — never by spending a paid get_post to reverse-engineer it.
    The doc param must document that ``blocks`` is a list of ``{text, flags}``
    and carry a worked example."""
    from excalibur_mcp import server

    doc = server.create_post.__doc__ or ""
    assert '"text"' in doc, "block schema (text field) is not documented"
    assert '"flags"' in doc, "block schema (flags field) is not documented"
    # A concrete, copy-pasteable example of the blocks list.
    assert '"blocks"' in doc and "[{" in doc, "no worked doc example"


# -- channels / Nostr options are validated on the way in ---------------------

@pytest.mark.asyncio
@pytest.mark.parametrize("doc", [
    {"blocks": [], "channels": {"x": False, "nostr": False}},
    {"blocks": [], "channels": {"nostr": "yes"}},
    {"blocks": [], "nostr": {"kind": 7}},
])
async def test_create_refuses_channels_the_publisher_could_not_honor(doc):
    create = AsyncMock()
    with patch.object(posts_tools.posts_db, "create_post", new=create), pytest.raises(ValueError):
        await posts_tools.create(
            _runtime(), TOOL, doc=doc, text_cache="hi", publish_at=None,
            recurrence=None, cease_at=None, status="draft", client_req_id="", npub=NPUB,
        )
    create.assert_not_awaited()


@pytest.mark.asyncio
async def test_create_stores_a_nostr_only_article_with_no_tweet_url():
    doc = {"blocks": [{"text": "Links win on Nostr.", "flags": []}],
           "channels": {"x": False, "nostr": True},
           "nostr": {"kind": 30023, "title": "Links", "hashtags": ["nostr"]}}
    create = AsyncMock(return_value={"post_id": PID, "status": "draft"})
    with patch.object(posts_tools.posts_db, "create_post", new=create):
        out = await posts_tools.create(
            _runtime(), TOOL, doc=doc, text_cache="Links win on Nostr.", publish_at=None,
            recurrence=None, cease_at=None, status="draft", client_req_id="", npub=NPUB,
        )
    assert out["post_id"] == PID
    assert create.await_args.kwargs["doc"] == doc
    assert create.await_args.kwargs["tweet_url"] is None


@pytest.mark.asyncio
async def test_update_refuses_a_doc_patch_with_bad_channels():
    with patch.object(posts_tools.posts_db, "update_post", new=AsyncMock()) as update, \
         pytest.raises(ValueError):
        await posts_tools.update(
            _runtime(), TOOL, post_id=PID,
            patch={"doc": {"blocks": [], "channels": {"x": False}}},
            text_cache=None, client_req_id="", npub=NPUB,
        )
    update.assert_not_awaited()

