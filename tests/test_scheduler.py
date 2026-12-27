"""Scheduler tests — finding due posts and launching a publisher for each.

The tick's whole contract: claim atomically, launch one background publisher per
due post, record what was dispatched, and return. It must never build content,
bill anyone, or wait to see how a publication turned out — those belong to the
publisher, and keeping them out is what lets a dynamic block take minutes.
"""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from excalibur_mcp import scheduler

NPUB = "npub1l94pd4qu4eszrl6ek032ftcnsu3tt9a7xvq2zp7eaxeklp6mrpzssmq8pf"


@pytest.fixture(autouse=True)
def _stub_run_ring():
    """The tick opens an audit row before any work and closes it with the
    summary; keep both off Neon and expose the closing mock."""
    with patch.object(scheduler.scheduler_runs, "begin_run", AsyncMock(return_value="run-1")), \
         patch.object(scheduler.scheduler_runs, "complete_run", AsyncMock()) as done:
        yield done


@pytest.fixture(autouse=True)
def _stub_claim():
    """Each template is claimed atomically before a resolver is launched.
    Default: the claim wins; a test overrides to None to simulate another tick
    already owning it."""
    with patch.object(
        scheduler.posts_db, "claim_for_resolve",
        AsyncMock(side_effect=lambda pid: {"post_id": pid}),
    ) as m:
        yield m


def _ready(*ids):
    """Finished bodies waiting for Phase 1 to post them."""
    return patch.object(
        scheduler.posts_db, "list_resolved_due",
        AsyncMock(return_value=[{"post_id": i, "npub": NPUB} for i in ids]),
    )


@pytest.fixture(autouse=True)
def _stub_post_claim():
    """Phase 1 claims a RESOLVED body. Default: the claim wins."""
    with patch.object(
        scheduler.posts_db, "claim_for_post",
        AsyncMock(side_effect=lambda pid: {"post_id": pid}),
    ) as m:
        yield m


@pytest.fixture(autouse=True)
def _stub_ready():
    """Phase 1 (posting finished bodies) is empty unless a test says otherwise.
    Keeping it empty also keeps `publish_one` — and with it the whole server
    bootstrap — out of a tick that has nothing to post."""
    with patch.object(
        scheduler.posts_db, "list_resolved_due", AsyncMock(return_value=[]),
    ) as m:
        yield m


@pytest.fixture(autouse=True)
def _stub_recovery():
    """Phase 0 (repairing stranded rows) finds nothing unless a test says so.

    Both sweeps are bulk statements against Neon, so leaving them live would
    drag the whole vault bootstrap into every tick assertion."""
    with patch.object(
        scheduler.posts_db, "recover_orphaned_sends", AsyncMock(return_value={}),
    ) as sends, patch.object(
        scheduler.posts_db, "pause_exhausted_firings", AsyncMock(return_value=[]),
    ) as exhausted:
        yield SimpleNamespace(sends=sends, exhausted=exhausted)


@pytest.fixture(autouse=True)
def _stub_dm_inbox_refresh():
    """Kind 10050 refresh talks to Neon and relays; keep ticks off both."""
    with patch(
        "excalibur_mcp.nostr_agent.refresh_missing_dm_inboxes",
        AsyncMock(return_value={"refreshed": [], "skipped": [], "failed": []}),
    ) as m:
        yield m


@pytest.fixture(autouse=True)
def _stub_harvest():
    """Phase 3 (metrics harvest) is a no-op unless a test opts in — keeps ticks
    off Neon and off patron OAuth while asserting post/resolve behaviour."""
    with patch(
        "excalibur_mcp.metrics_harvest.process_due_harvests",
        AsyncMock(return_value={
            "kind": "harvest", "captured": [], "failed": [], "processed": 0,
        }),
    ) as m:
        yield m


def _runtime(**over):
    rt = SimpleNamespace()
    rt.start_async_job = AsyncMock(return_value={"claim_check": "cc-1", "status": "pending"})
    for k, v in over.items():
        setattr(rt, k, v)
    return rt


def _due(*ids):
    return [{"post_id": i, "npub": NPUB} for i in ids]


def _list_due(*ids):
    """Templates the RESOLVE phase should pick up this tick."""
    return patch.object(
        scheduler.posts_db, "list_due_for_resolve", AsyncMock(return_value=_due(*ids)),
    )


@pytest.mark.asyncio
async def test_launches_one_resolver_per_due_template(_stub_run_ring):
    rt = _runtime()
    with _list_due("p1", "p2", "p3"):
        out = await scheduler.process_due_posts(rt)

    assert out["processed"] == 3
    assert [x["post_id"] for x in out["resolving"]] == ["p1", "p2", "p3"]
    assert rt.start_async_job.await_count == 3
    # each launch names the publisher kind, the owner, and only the post id —
    # content never travels through job params
    kind, owner, params = rt.start_async_job.await_args.args
    assert kind == "resolve_post_body" and owner == NPUB and params == {"post_id": "p3"}
    # bounded well past a single block's 900s ceiling, under the claim lease
    assert rt.start_async_job.await_args.kwargs["max_runtime_seconds"] == scheduler.RESOLVE_MAX_RUNTIME_S
    assert scheduler.RESOLVE_MAX_RUNTIME_S > 900
    _stub_run_ring.assert_awaited_once_with("run-1", out)


@pytest.mark.asyncio
async def test_claims_before_launching(_stub_claim):
    """The claim is what removes the post from the due set. Launching first
    would let a second tick find the same post and publish it twice."""
    rt = _runtime()
    order = []
    _stub_claim.side_effect = lambda pid: (order.append(f"claim:{pid}"), {"post_id": pid})[1]
    rt.start_async_job = AsyncMock(side_effect=lambda *a, **k: (order.append("launch"), {})[1])
    with _list_due("p1"):
        await scheduler.process_due_posts(rt)
    assert order == ["claim:p1", "launch"]


@pytest.mark.asyncio
async def test_post_claimed_by_another_tick_is_not_launched(_stub_claim):
    rt = _runtime()
    _stub_claim.side_effect = None
    _stub_claim.return_value = None  # another tick already owns it
    with _list_due("p1"):
        out = await scheduler.process_due_posts(rt)
    rt.start_async_job.assert_not_awaited()
    assert out["resolving"] == []
    assert out["contended"][0]["reason"] == "claimed_by_another_tick"


@pytest.mark.asyncio
async def test_one_failed_launch_does_not_stop_the_rest():
    """A tick dispatches for many owners; one bad launch must not strand the
    others. The failed post keeps its claim and returns via the lease."""
    rt = _runtime()
    rt.start_async_job = AsyncMock(
        side_effect=[RuntimeError("job store down"), {"claim_check": "cc-2"}],
    )
    with _list_due("p1", "p2"):
        out = await scheduler.process_due_posts(rt)
    assert [x["post_id"] for x in out["resolving"]] == ["p2"]
    assert out["contended"][0]["post_id"] == "p1"
    assert "launch_failed" in out["contended"][0]["reason"]


@pytest.mark.asyncio
async def test_quiet_tick_records_a_heartbeat(_stub_run_ring):
    """Nothing due is still a tick that ran — the row proves the cron is alive."""
    rt = _runtime()
    with _list_due():
        out = await scheduler.process_due_posts(rt)
    assert out["kind"] == "tick"
    assert out["processed"] == 0 and out["resolving"] == [] and out["contended"] == []
    assert out["harvest"]["kind"] == "harvest"
    _stub_run_ring.assert_awaited_once()


@pytest.mark.asyncio
async def test_harvest_phase_runs_after_resolve(_stub_harvest):
    """Metrics harvest is phase 3 of every tick — same cron, no separate daemon."""
    rt = _runtime()
    _stub_harvest.return_value = {
        "kind": "harvest",
        "captured": [{"job_id": "j1", "outcome": "captured"}],
        "failed": [],
        "processed": 1,
    }
    with _list_due():
        out = await scheduler.process_due_posts(rt)
    _stub_harvest.assert_awaited_once_with(rt)
    assert out["harvest"]["processed"] == 1
    assert out["processed"] == 1  # resolve 0 + harvest 1
    assert out["who"]["contract"] == "recover-post-resolve-harvest/2"


@pytest.mark.asyncio
async def test_tick_never_touches_content_or_money():
    """The separation, asserted: a tick has no billing surface and no X client.
    If it grew one, these attributes would be accessed and the fake would raise."""
    rt = _runtime()
    with _list_due("p1", "p2"):
        await scheduler.process_due_posts(rt)
    # SimpleNamespace has no _apply_billing / rollback_debit / load_credentials —
    # reaching for any of them would have raised AttributeError above.
    assert not hasattr(rt, "_apply_billing")
    assert not hasattr(rt, "load_credentials")


# -- heartbeat identity ------------------------------------------------------

def test_who_names_the_build(monkeypatch):
    """A heartbeat that only says "alive" can't answer "which deployment?" —
    and this service has served cached bytes while reporting a fresh version,
    so the commit travels alongside."""
    monkeypatch.setenv("FASTMCP_CLOUD_GIT_COMMIT_SHA", "da6905443ecb99fafcf9d78")
    who = scheduler._who()
    assert who["commit"] == "da69054"  # short, not the full 40 chars
    assert who["version"]  # whatever the wheel reports


def test_who_omits_the_commit_when_unbuilt(monkeypatch):
    """Local runs have no build SHA; the field is absent rather than empty."""
    monkeypatch.delenv("FASTMCP_CLOUD_GIT_COMMIT_SHA", raising=False)
    assert "commit" not in scheduler._who()


@pytest.mark.asyncio
async def test_quiet_tick_still_says_who_it_is():
    """The whole point: the do-nothing tick is the one that most needs to be
    worth reading."""
    rt = _runtime()
    with _list_due():
        out = await scheduler.process_due_posts(rt)
    assert out["processed"] == 0
    assert out["who"]["version"]


# -- the forecast ------------------------------------------------------------

def _upcoming_rows(*rows):
    return patch.object(scheduler.posts_db, "upcoming_by_owner", AsyncMock(return_value=list(rows)))


@pytest.mark.asyncio
async def test_quiet_tick_forecasts_what_is_coming():
    """The heartbeat's whole job: say what happens next, not just that we live."""
    rt = _runtime()
    soon = datetime.now(timezone.utc) + timedelta(minutes=47)
    with _list_due(), _upcoming_rows({"npub": NPUB, "count": 3, "next_at": soon}):
        out = await scheduler.process_due_posts(rt)
    up = out["upcoming"]
    assert up["count"] == 3
    assert 46 <= up["next_in_minutes"] <= 48  # rounded from real clock arithmetic


@pytest.mark.asyncio
async def test_forecast_totals_across_owners_and_takes_the_soonest():
    rt = _runtime()
    now = datetime.now(timezone.utc)
    with _list_due(), _upcoming_rows(
        {"npub": NPUB, "count": 2, "next_at": now + timedelta(minutes=120)},
        {"npub": "npub1other", "count": 1, "next_at": now + timedelta(minutes=10)},
    ):
        out = await scheduler.process_due_posts(rt)
    assert out["upcoming"]["count"] == 3  # every owner's posts
    assert out["upcoming"]["next_in_minutes"] <= 11  # the soonest of them all
    # …but kept per-owner too, so the log can be scoped without re-querying
    assert out["upcoming"]["by_owner"][NPUB]["count"] == 2


@pytest.mark.asyncio
async def test_empty_queue_is_stated_not_omitted():
    """'nothing scheduled ahead' is information — a queue that quietly emptied
    should be visible, not indistinguishable from a missing field."""
    rt = _runtime()
    with _list_due(), _upcoming_rows():
        out = await scheduler.process_due_posts(rt)
    assert out["upcoming"]["count"] == 0


@pytest.mark.asyncio
async def test_a_broken_forecast_never_fails_the_tick():
    """Dispatching the present matters more than describing the future."""
    rt = _runtime()
    with _list_due("p1"), \
         patch.object(scheduler.posts_db, "upcoming_by_owner",
                      AsyncMock(side_effect=RuntimeError("neon down"))):
        out = await scheduler.process_due_posts(rt)
    assert [x["post_id"] for x in out["resolving"]] == ["p1"]  # the work still happened
    assert out["upcoming"] == {}


@pytest.mark.asyncio
async def test_the_heartbeat_carries_a_marker_the_environment_cannot_fake(_stub_run_ring):
    """`version` and `commit` describe the build REQUEST — they come from package
    metadata and an env var, so a container serving a cached wheel layer reports
    them happily while executing old code. That happened on 2026-08-02: twelve
    ticks claimed commit a9a4ca3 while emitting the previous summary shape.

    `contract` is a literal in this module, so it travels only with the code."""
    rt = _runtime()
    with _list_due():
        out = await scheduler.process_due_posts(rt)

    assert out["who"]["contract"] == scheduler._TICK_CONTRACT
    # and the shape it names is the shape actually produced
    assert "posted" in out and "resolving" in out
    assert "launched" not in out, "the single-phase key must be gone"


class TestPhaseZeroRepairsWhatWasStranded:
    """Recovery runs first so a repaired post publishes in the same tick, and is
    best-effort so a failed repair never costs a publication."""

    @pytest.mark.asyncio
    async def test_a_recovered_body_is_posted_in_the_same_tick(
        self, _stub_run_ring, _stub_recovery, _stub_post_claim, _stub_ready,
    ):
        """The point of Phase 0 running before Phase 1. Sequenced the other way, a
        post rescued from `sending` would wait another half hour for the next
        cron — on top of however long it was already stranded."""
        _stub_recovery.sends.return_value = {
            "resumed": [{"post_id": "p1", "npub": NPUB}],
        }
        _stub_ready.return_value = [{"post_id": "p1", "npub": NPUB}]
        rt = _runtime()
        posted = AsyncMock(return_value={"outcome": "posted"})
        with _list_due(), patch("excalibur_mcp.publisher.publish_one", posted):
            out = await scheduler.process_due_posts(rt)

        posted.assert_awaited_once()
        assert out["recovered"]["resumed"][0]["post_id"] == "p1"
        assert out["processed"] == 2, "the repair and the publication both count"

    @pytest.mark.asyncio
    async def test_a_failed_sweep_never_sinks_the_tick(
        self, _stub_run_ring, _stub_recovery, _stub_post_claim,
    ):
        _stub_recovery.sends.side_effect = RuntimeError("neon down")
        rt = _runtime()
        with _list_due("p1"):
            out = await scheduler.process_due_posts(rt)
        assert [x["post_id"] for x in out["resolving"]] == ["p1"]
        assert "recovered" not in out

    @pytest.mark.asyncio
    async def test_an_exhausted_post_is_paused_on_the_resolve_horizon(
        self, _stub_run_ring, _stub_recovery,
    ):
        """Paused on the same horizon the resolver would have picked it up, so the
        stop lands exactly where the silence used to begin."""
        _stub_recovery.exhausted.return_value = [{"post_id": "p9", "npub": NPUB}]
        rt = _runtime()
        with _list_due():
            out = await scheduler.process_due_posts(rt)
        assert out["recovered"]["exhausted"][0]["post_id"] == "p9"
        _stub_recovery.exhausted.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_a_quiet_tick_reports_no_recovery_key_at_all(
        self, _stub_run_ring, _stub_recovery,
    ):
        """Nothing stranded is the normal case; it must not add noise to every
        heartbeat, or the key stops meaning anything when it does appear."""
        rt = _runtime()
        with _list_due():
            out = await scheduler.process_due_posts(rt)
        assert "recovered" not in out


@pytest.mark.asyncio
async def test_phase_one_posts_a_resolved_body(_stub_run_ring, _stub_post_claim):
    """Phase 1 must CLAIM the state it listed.

    It listed `resolved` rows and then called `claim_due_post`, which accepts
    only `scheduled` (or a stale `sending`) — so every claim returned None and
    the poster skipped every post, silently, forever. Two finished posts sat
    unsent for hours. The default `_stub_ready` returns [] , so no test ever put
    a row through this path until this one.
    """
    rt = _runtime()
    posted = AsyncMock(return_value={"outcome": "posted"})
    with _list_due(), _ready("p1", "p2"), \
         patch("excalibur_mcp.publisher.publish_one", posted):
        out = await scheduler.process_due_posts(rt)

    assert _stub_post_claim.await_count == 2, "each ready body must be claimed"
    assert posted.await_count == 2, "and actually posted"
    assert [x["post_id"] for x in out["posted"]] == ["p1", "p2"]
    assert out["processed"] == 2


@pytest.mark.asyncio
async def test_a_body_claimed_by_another_tick_is_not_posted_twice(
    _stub_run_ring, _stub_post_claim,
):
    _stub_post_claim.side_effect = lambda pid: None
    rt = _runtime()
    posted = AsyncMock(return_value={"outcome": "posted"})
    with _list_due(), _ready("p1"), \
         patch("excalibur_mcp.publisher.publish_one", posted):
        out = await scheduler.process_due_posts(rt)

    posted.assert_not_awaited()
    assert out["posted"] == []


@pytest.mark.asyncio
async def test_one_bad_post_does_not_stop_the_rest(_stub_run_ring):
    rt = _runtime()
    posted = AsyncMock(side_effect=[RuntimeError("boom"), {"outcome": "posted"}])
    with _list_due(), _ready("p1", "p2"), \
         patch("excalibur_mcp.publisher.publish_one", posted):
        out = await scheduler.process_due_posts(rt)

    assert [x["outcome"] for x in out["posted"]] == ["error", "posted"]
    assert "boom" in out["posted"][0]["reason"]
