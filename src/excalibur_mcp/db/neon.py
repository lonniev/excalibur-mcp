"""eXcalibur domain persistence on top of the wheel's NeonVault.

Mechanism modeled on ``optionality-mcp/db/neon.py`` (the canonical DPYC
pattern), but the **schema is eXcalibur's own** — a single purpose-built
``posts`` table (the posts-persistence contract), not a port of any other
operator's tables.

- The wheel's ``vault._t(...)`` schema-prefixes every table into the
  operator's own Postgres role/schema, so a bare ``posts`` cannot collide
  across operators — no extra name prefix is needed.
- ``_ensure_domain_schema(vault)`` runs idempotent ``CREATE TABLE IF NOT
  EXISTS`` on first vault use. This matches every DPYC operator — there is no
  separate migration runner. The canonical DDL is also kept (documentation
  only) at ``db/migrations/0001_initial.sql`` in lock-step with this file.
- ``execute()``/``fetch()``/``fetchrow()`` are thin wrappers that auto-rewrite
  bare domain table names to their schema-qualified form before dispatching to
  the vault.
"""

from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

_vault: Any = None
_schema_done: bool = False

# Bare domain table names. The wheel's vault._t() schema-prefixes each into the
# operator's own role/schema, so the logical name stays the contract's ``posts``.
_DOMAIN_TABLES: tuple[str, ...] = (
        "posts",
        "snippets",
        "scheduler_runs",
        "voice",
        "post_metrics_snapshot",
        "metrics_harvest_job",
        "follower_snapshot",
        "conversation_queries",
        "conversations",
        "conversation_runs",
        "conversation_hits",
        "nostr_agents",
    )


def _follower_snapshot_channel_migrate(t: Any) -> tuple[str, ...]:
    """Add ``channel`` to live ``follower_snapshot`` rows and widen the key.

    Existing operator schemas stored one X reading per (npub, day). Backfill
    those rows as ``channel = 'x'`` and replace the primary key so a Nostr
    reading on the same day cannot overwrite or collide with X. Idempotent:
    a table already keyed by (npub, channel, captured_on) is left alone.
    Never deletes rows.
    """
    table = t("follower_snapshot")
    return (
        f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT 'x'",
        f"UPDATE {table} SET channel = 'x' WHERE channel IS NULL OR btrim(channel) = ''",
        (
            "DO $$ DECLARE pk_name text; pk_def text; BEGIN "
            "SELECT c.conname, pg_get_constraintdef(c.oid) INTO pk_name, pk_def "
            "FROM pg_constraint c "
            f"WHERE c.conrelid = '{table}'::regclass AND c.contype = 'p'; "
            "IF pk_def IS NOT NULL AND pk_def <> 'PRIMARY KEY (npub, channel, captured_on)' THEN "
            f"EXECUTE format('ALTER TABLE {table} DROP CONSTRAINT %I', pk_name); "
            f"EXECUTE 'ALTER TABLE {table} ADD PRIMARY KEY (npub, channel, captured_on)'; "
            "ELSIF pk_def IS NULL THEN "
            f"EXECUTE 'ALTER TABLE {table} ADD PRIMARY KEY (npub, channel, captured_on)'; "
            "END IF; END $$"
        ),
    )


def _query_id_backfill(t: Any) -> str:
    """One run per (npub, query_id) holding the leads that column named, then
    drop the column. Leads with no query (earlier ad hoc searches) get one ad
    hoc run per patron. Guarded on the column, so it is a no-op once done."""
    leads, runs, hits = t("conversations"), t("conversation_runs"), t("conversation_hits")
    return (
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_attribute "
        f"WHERE attrelid = '{leads}'::regclass AND attname = 'query_id' AND NOT attisdropped) THEN "
        f"EXECUTE 'INSERT INTO {runs} (npub, query_id, query_text, ran_at) "
        f"SELECT npub, query_id, MIN(query_text), MAX(last_seen_at) FROM {leads} "
        "GROUP BY npub, query_id'; "
        f"EXECUTE 'INSERT INTO {hits} (run_id, lead_id) "
        f"SELECT r.id, c.id FROM {leads} c JOIN {runs} r "
        "ON r.npub = c.npub AND r.query_id IS NOT DISTINCT FROM c.query_id "
        "ON CONFLICT DO NOTHING'; "
        f"EXECUTE 'ALTER TABLE {leads} DROP COLUMN query_id'; "
        "END IF; END $$"
    )


async def _get_vault() -> Any:
    """Obtain the operator's NeonVault, lazy-initializing schema on first use."""
    global _vault, _schema_done
    if _vault is None:
        # Imported lazily to avoid a circular import at module load
        # (server imports the runtime; the runtime owns the vault).
        from excalibur_mcp.server import runtime

        _vault = await runtime.vault()
        logger.info(
            "Vault obtained, schema_prefix=%s",
            getattr(_vault, "_schema_prefix", ""),
        )
    if not _schema_done:
        _schema_done = True
        try:
            await _ensure_domain_schema(_vault)
            logger.info("eXcalibur domain schema ensured")
        except Exception as e:
            logger.error("Domain schema init failed: %s", e)
            _schema_done = False
    return _vault


def _qualify(query: str) -> str:
    """Rewrite bare domain table names with their schema-qualified form."""
    if not _vault:
        return query
    t = _vault._t
    q = query
    for bare in _DOMAIN_TABLES:
        q = re.sub(rf"(?<![.\w]){bare}(?=[\s(,;)]|$)", t(bare), q)
    return q


async def _ensure_domain_schema(vault: Any) -> None:
    """Create eXcalibur's ``posts`` table idempotently (purpose-built)."""
    t = vault._t
    stmts = [
        f"CREATE TABLE IF NOT EXISTS {t('posts')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "npub TEXT NOT NULL, "
        "status TEXT NOT NULL DEFAULT 'draft', "  # draft|scheduled|sent|archived
        "title TEXT, "                     # optional human label; falls back to first body line
        "doc JSONB NOT NULL, "
        "text_cache TEXT, "
        "publish_at TIMESTAMPTZ, "
        "recurrence JSONB, "
        "cease_at TIMESTAMPTZ, "
        "last_sent_at TIMESTAMPTZ, "
        "tweet_url TEXT, "
        "last_attempt_at TIMESTAMPTZ, "    # when the scheduler last TRIED to fire it
        "last_attempt_reason TEXT, "       # why a try didn't post (skip/error reason)
        "last_attempt_detail TEXT, "       # ...in the words of whatever refused
        "template_id UUID, "               # sent occurrence → its recurring template's id
        "client_req_id TEXT, "
        "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",

        # Idempotent column adds for tables created before these columns existed.
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS title TEXT",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS tweet_url TEXT",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS last_attempt_reason TEXT",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS last_attempt_detail TEXT",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS template_id UUID",

        # Archive is the owner's "retire this post", and the only state with no
        # scheduler path out. When and why it happened travel with the row, so
        # a batch nobody remembers choosing can be traced and undone.
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS archived_reason TEXT",

        # Two-phase publishing (resolve, then post). Only resolution is slow —
        # a dynamic block runs 90-210s against an LLM — while posting is one
        # HTTPS call and two row writes. Carrying both in one claim forced a
        # 45-minute lease over work that is mostly milliseconds, and made every
        # publisher a long-runner that dies with its container.
        #
        # `resolved_at` marks the body complete and is the poster's readiness
        # test; `resolve_attempts` stops a permanently-failing block from
        # burning the owner's LLM fare on every tick, forever.
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS resolve_attempts INT NOT NULL DEFAULT 0",

        # What THIS firing built, kept apart from what the author wrote.
        #
        # Resolution used to write its output back into `doc`, and a dynamic
        # block's prompt IS its `text` — so the first firing of a recurring
        # template overwrote the prompt with that firing's answer (or, when the
        # model was unreachable, with the fallback) and marked the block
        # resolved. Advancing the recurrence never restored it, so the template
        # was destroyed by its own first success: frozen, silently static, and
        # unrecoverable because `doc` has no history.
        #
        # `render` is that per-firing scratch space. `doc` is authored state and
        # changes only when a human edits it; `render` is derived, cleared at
        # every recurrence boundary, and rebuilt from `doc` on the next firing.
        # Keeping partial progress here is still what stops a worker that died
        # after three of four paid blocks from re-billing the owner.
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS render JSONB",

        # Evidence that a request MAY have reached X. Stamped by a fenced
        # compare-and-set that authorizes the call itself, so its presence means
        # "we were cleared to talk to X and may have done so".
        #
        # Its ABSENCE is not proof that nothing was sent — on a row written
        # before this column existed there was nothing to stamp. That is why
        # recovery pairs it with `resolved_at`: only a post-split row can have
        # been claimed for posting, so `x_call_at IS NULL AND resolved_at IS NOT
        # NULL` is the one combination that proves the publisher died before the
        # call. Deliberately NOT backfilled: this runs on every boot, so any
        # staleness-guarded backfill would keep re-converting recoverable
        # orphans into pauses forever.
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS x_call_at TIMESTAMPTZ",

        # The recovery sweep's work-list. Partial, so the common tick that finds
        # nothing orphaned is an index-only scan rather than a seq scan.
        f"CREATE INDEX IF NOT EXISTS posts_sending_idx ON {t('posts')} "
        "(last_attempt_at) WHERE status = 'sending'",

        # The poster's work-list: bodies finished resolving and now due. Narrow
        # and partial so the common tick is an index-only scan.
        f"CREATE INDEX IF NOT EXISTS posts_resolved_due_idx ON {t('posts')} "
        "(publish_at) WHERE status = 'resolved'",

        # Where this firing reached Nostr, when the post's channels include it.
        # `nostr_event_id` is the main event (the kind-30023 article, or the
        # kind-1 note); `nostr_naddr` is set only for an article and is what a
        # reader pastes into a client. `nostr_published_at` is the FIRST publish
        # — NIP-23 keeps it across edits, so a re-send reuses it. `nostr_relays`
        # is the per-relay accept/reject of the last publish, shown as reach.
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS nostr_event_id TEXT",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS nostr_naddr TEXT",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS nostr_published_at TIMESTAMPTZ",
        f"ALTER TABLE {t('posts')} ADD COLUMN IF NOT EXISTS nostr_relays JSONB",

        f"CREATE INDEX IF NOT EXISTS posts_owner_idx ON {t('posts')} (npub, status)",

        f"CREATE INDEX IF NOT EXISTS posts_due_idx ON {t('posts')} (status, publish_at) "
        "WHERE status = 'scheduled'",

        # Reverse link: list every sent occurrence fired from a recurring template.
        f"CREATE INDEX IF NOT EXISTS posts_template_idx ON {t('posts')} (npub, template_id) "
        "WHERE template_id IS NOT NULL",

        # One occurrence per (template, scheduled slot) — the idempotency key for
        # a recurring firing. `record_occurrence_and_advance` already makes the
        # snapshot and the template advance atomic, so a publisher can no longer
        # die between them; this is the backstop for every other way a second
        # firing could be attempted. A duplicate now raises instead of quietly
        # tweeting twice, which is the failure that hid for a whole afternoon on
        # 2026-07-30: two rows, two tweets, one publish_at, and no complaint.
        #
        # NOTE: if the table already holds a duplicate pair, this DDL fails and is
        # logged (schema bootstrap is non-fatal by design). That log naming this
        # index IS the finding — resolve the older occurrence and it takes.
        f"CREATE UNIQUE INDEX IF NOT EXISTS posts_occurrence_slot_uniq ON {t('posts')} "
        "(template_id, publish_at) WHERE template_id IS NOT NULL",

        # Reusable post snippets (openings/footers/CTAs), npub-scoped. Favorites
        # surface as one-click chiclets in the editor. ``doc`` carries the same
        # block/flag document a post does, so the editor is identical for both.
        f"CREATE TABLE IF NOT EXISTS {t('snippets')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "npub TEXT NOT NULL, "
        "name TEXT NOT NULL, "
        "body TEXT NOT NULL, "
        "doc JSONB, "
        "favorite BOOLEAN NOT NULL DEFAULT FALSE, "
        "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",

        # Idempotent column add for snippets tables created before doc existed.
        f"ALTER TABLE {t('snippets')} ADD COLUMN IF NOT EXISTS doc JSONB",

        f"CREATE INDEX IF NOT EXISTS snippets_owner_idx ON {t('snippets')} "
        "(npub, favorite DESC, created_at DESC)",

        # Scheduler-tick audit ring. Each process_scheduled_posts run records its
        # outcome summary so the FE debug log can surface what the Cloudflare
        # cron Worker is doing (esp. per-post skip/error reasons). The vault is
        # single-operator, so no npub column — the whole table is the operator's.
        f"CREATE TABLE IF NOT EXISTS {t('scheduler_runs')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "run_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "summary JSONB NOT NULL)",

        f"CREATE INDEX IF NOT EXISTS scheduler_runs_recent_idx "
        f"ON {t('scheduler_runs')} (run_at DESC)",

        # The patron's writing Voice — a per-npub singleton (one profile blurb +
        # a list of {text, on} "banned construction" chips the editor feeds to
        # refine_post_region). npub is the primary key, so save is an upsert.
        f"CREATE TABLE IF NOT EXISTS {t('voice')} ("
        "npub TEXT PRIMARY KEY, "
        "profile TEXT NOT NULL DEFAULT '', "
        "bans JSONB NOT NULL DEFAULT '[]', "
        "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        # The owner's shop-link tagging, {"on": bool, "hosts": [...]}. NULL is
        # "never chosen": their posts are tagged for the operator's default hosts.
        f"ALTER TABLE {t('voice')} ADD COLUMN IF NOT EXISTS link_tags JSONB",

        # Append-only X post metrics. non_public_metrics / organic_metrics are
        # only available for 30 days after authorship under user-context OAuth —
        # whatever is not snapshotted here is permanently lost. Never upsert.
        f"CREATE TABLE IF NOT EXISTS {t('post_metrics_snapshot')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "post_id UUID NOT NULL, "
        "tweet_id TEXT, "
        "npub TEXT NOT NULL, "
        "captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "t_offset INT NOT NULL DEFAULT 0, "  # seconds since send
        "impressions INT, "
        "likes INT, "
        "replies INT, "
        "reposts INT, "
        "quotes INT, "
        "bookmarks INT, "
        "url_link_clicks INT, "
        "user_profile_clicks INT, "
        "link_placement TEXT, "             # body | first_reply | none
        "snippet_ids JSONB NOT NULL DEFAULT '[]', "
        "voice_id TEXT, "
        "cadence_key TEXT, "                # 15m | 1h | … | 28d
        "raw JSONB, "
        "channel TEXT NOT NULL DEFAULT 'x', "
        "native_id TEXT, "
        "reactions INT, "
        "zaps_count INT, "
        "zaps_sats BIGINT)",

        f"CREATE INDEX IF NOT EXISTS post_metrics_owner_post_idx "
        f"ON {t('post_metrics_snapshot')} (npub, post_id, captured_at)",

        f"CREATE INDEX IF NOT EXISTS post_metrics_tweet_idx "
        f"ON {t('post_metrics_snapshot')} (tweet_id, captured_at)",

        f"CREATE INDEX IF NOT EXISTS post_metrics_cadence_idx "
        f"ON {t('post_metrics_snapshot')} (npub, cadence_key) "
        "WHERE cadence_key IS NOT NULL",

        # Decaying-cadence harvest queue. A missed tick is permanent data loss,
        # so attempts + dead-letter (status='dead') replace silent drops.
        f"CREATE TABLE IF NOT EXISTS {t('metrics_harvest_job')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "post_id UUID NOT NULL, "
        "tweet_id TEXT, "
        "npub TEXT NOT NULL, "
        "cadence_key TEXT NOT NULL, "
        "due_at TIMESTAMPTZ NOT NULL, "
        "sent_at TIMESTAMPTZ NOT NULL, "
        "link_placement TEXT, "
        "snippet_ids JSONB NOT NULL DEFAULT '[]', "
        "voice_id TEXT, "
        "status TEXT NOT NULL DEFAULT 'pending', "  # pending|harvesting|done|dead
        "attempts INT NOT NULL DEFAULT 0, "
        "last_attempt_at TIMESTAMPTZ, "
        "last_error TEXT, "
        "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "channel TEXT NOT NULL DEFAULT 'x', "
        "native_id TEXT)",

        # Existing operator schemas were created with tweet_id NOT NULL and a
        # (post, cadence) unique key. Widen in place; historical X rows stay.
        f"ALTER TABLE {t('post_metrics_snapshot')} ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT 'x'",
        f"ALTER TABLE {t('post_metrics_snapshot')} ADD COLUMN IF NOT EXISTS native_id TEXT",
        f"ALTER TABLE {t('post_metrics_snapshot')} ADD COLUMN IF NOT EXISTS reactions INT",
        f"ALTER TABLE {t('post_metrics_snapshot')} ADD COLUMN IF NOT EXISTS zaps_count INT",
        f"ALTER TABLE {t('post_metrics_snapshot')} ADD COLUMN IF NOT EXISTS zaps_sats BIGINT",
        f"ALTER TABLE {t('post_metrics_snapshot')} ALTER COLUMN tweet_id DROP NOT NULL",
        f"UPDATE {t('post_metrics_snapshot')} SET native_id = tweet_id "
        "WHERE native_id IS NULL AND tweet_id IS NOT NULL",
        f"ALTER TABLE {t('metrics_harvest_job')} ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT 'x'",
        f"ALTER TABLE {t('metrics_harvest_job')} ADD COLUMN IF NOT EXISTS native_id TEXT",
        f"ALTER TABLE {t('metrics_harvest_job')} ALTER COLUMN tweet_id DROP NOT NULL",
        f"UPDATE {t('metrics_harvest_job')} SET native_id = tweet_id "
        "WHERE native_id IS NULL AND tweet_id IS NOT NULL",

        # One job per (post, channel, cadence) so a dual-channel send harvests
        # X and Nostr independently. Drop the old (post, cadence) key first.
        (
            f"DROP INDEX IF EXISTS {t('metrics_harvest_job').rsplit('.', 1)[0]}."
            "metrics_harvest_post_cadence_uniq"
            if "." in t("metrics_harvest_job")
            else "DROP INDEX IF EXISTS metrics_harvest_post_cadence_uniq"
        ),
        f"CREATE UNIQUE INDEX IF NOT EXISTS metrics_harvest_post_channel_cadence_uniq "
        f"ON {t('metrics_harvest_job')} (post_id, channel, cadence_key)",

        f"CREATE INDEX IF NOT EXISTS metrics_harvest_due_idx "
        f"ON {t('metrics_harvest_job')} (due_at) "
        "WHERE status IN ('pending', 'harvesting')",

        f"CREATE INDEX IF NOT EXISTS metrics_harvest_owner_idx "
        f"ON {t('metrics_harvest_job')} (npub, status)",

        # One follower reading per patron per channel per UTC day. X reports
        # only the current count, so growth exists only if it is written down
        # here. Nostr counts come from kind-3 contact lists and live beside X.
        f"CREATE TABLE IF NOT EXISTS {t('follower_snapshot')} ("
        "npub TEXT NOT NULL, "
        "channel TEXT NOT NULL DEFAULT 'x', "
        "captured_on DATE NOT NULL, "
        "followers INT NOT NULL, "
        "following INT, "
        "captured_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "PRIMARY KEY (npub, channel, captured_on))",
        *_follower_snapshot_channel_migrate(t),

        # Conversation leads — X posts whose authors are asking something the
        # patron could answer. A saved query is the patron's own selector (no
        # domain vocabulary lives in the server); `weights` holds only what
        # they overrode; `since_id` lets a re-run read (and the operator pay
        # for) new posts only.
        f"CREATE TABLE IF NOT EXISTS {t('conversation_queries')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "npub TEXT NOT NULL, "
        "name TEXT NOT NULL, "
        "query TEXT NOT NULL, "
        "weights JSONB NOT NULL DEFAULT '{}', "
        "safe_defaults BOOLEAN NOT NULL DEFAULT TRUE, "
        "since_id TEXT, "
        "last_run_at TIMESTAMPTZ, "
        "last_run_posts_read INT, "
        "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "channel TEXT NOT NULL DEFAULT 'x', "
        "since_ts BIGINT)",

        f"CREATE INDEX IF NOT EXISTS conversation_queries_owner_idx "
        f"ON {t('conversation_queries')} (npub, updated_at DESC)",

        f"CREATE UNIQUE INDEX IF NOT EXISTS conversation_queries_name_uniq "
        f"ON {t('conversation_queries')} (npub, lower(name))",

        f"ALTER TABLE {t('conversation_queries')} ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT 'x'",
        f"ALTER TABLE {t('conversation_queries')} ADD COLUMN IF NOT EXISTS since_ts BIGINT",

        # One row per (patron, X conversation). What is kept of a third party's
        # post is public and only what opens the thread and scores it: text,
        # ids, handle, counts, and the profile location string as X publishes
        # it. `status` is the patron's and is never touched by a re-run.
        f"CREATE TABLE IF NOT EXISTS {t('conversations')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "npub TEXT NOT NULL, "
        "query_text TEXT NOT NULL, "
        "conversation_id TEXT NOT NULL, "
        "tweet_id TEXT, "
        "author_id TEXT NOT NULL, "
        "author_username TEXT NOT NULL, "
        "author_followers INT, "
        "author_location TEXT, "
        "text TEXT NOT NULL, "
        "posted_at TIMESTAMPTZ, "
        "reply_count INT NOT NULL DEFAULT 0, "
        "like_count INT NOT NULL DEFAULT 0, "
        "is_reply BOOLEAN NOT NULL DEFAULT FALSE, "
        "has_media BOOLEAN NOT NULL DEFAULT FALSE, "
        "score SMALLINT NOT NULL DEFAULT 0, "
        "signals JSONB NOT NULL DEFAULT '[]', "
        "status TEXT NOT NULL DEFAULT 'new', "  # new|seen|engaged|dismissed
        "found_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "status_at TIMESTAMPTZ, "
        "channel TEXT NOT NULL DEFAULT 'x', "
        "native_id TEXT, "
        "native_thread_id TEXT, "
        "author_npub TEXT, "
        "author_nip05 TEXT, "
        "author_lud16 TEXT, "
        "reply_native_id TEXT, "
        "reply_url TEXT)",

        # The patron's own reply, once posted through eXcalibur: X's id for it
        # and when. Set together with status='engaged'; never by a search run.
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS reply_tweet_id TEXT",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS replied_at TIMESTAMPTZ",

        # Channel-native lead identity. Historical X rows stay: channel defaults
        # to x, native_id backfills from tweet_id, uniqueness widens so a Nostr
        # thread id cannot collide with an X conversation id.
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS channel TEXT NOT NULL DEFAULT 'x'",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS native_id TEXT",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS native_thread_id TEXT",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS author_npub TEXT",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS author_nip05 TEXT",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS author_lud16 TEXT",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS reply_native_id TEXT",
        f"ALTER TABLE {t('conversations')} ADD COLUMN IF NOT EXISTS reply_url TEXT",
        f"ALTER TABLE {t('conversations')} ALTER COLUMN tweet_id DROP NOT NULL",
        f"UPDATE {t('conversations')} SET native_id = tweet_id "
        "WHERE native_id IS NULL AND tweet_id IS NOT NULL",
        f"UPDATE {t('conversations')} SET native_thread_id = conversation_id "
        "WHERE native_thread_id IS NULL AND conversation_id IS NOT NULL",
        (
            f"DROP INDEX IF EXISTS {t('conversations').rsplit('.', 1)[0]}."
            "conversations_owner_conv_uniq"
            if "." in t("conversations")
            else "DROP INDEX IF EXISTS conversations_owner_conv_uniq"
        ),
        f"CREATE UNIQUE INDEX IF NOT EXISTS conversations_owner_channel_conv_uniq "
        f"ON {t('conversations')} (npub, channel, conversation_id)",

        f"CREATE INDEX IF NOT EXISTS conversations_owner_score_idx "
        f"ON {t('conversations')} (npub, status, score DESC)",

        # One row per search the patron ran: a saved query's re-run, or an ad
        # hoc search (query_id NULL). A hit says this run found that lead, so a
        # thread two queries both found shows under each of them.
        f"CREATE TABLE IF NOT EXISTS {t('conversation_runs')} ("
        "id UUID PRIMARY KEY DEFAULT gen_random_uuid(), "
        "npub TEXT NOT NULL, "
        "query_id UUID, "
        "query_text TEXT NOT NULL, "
        "ran_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "posts_read INT NOT NULL DEFAULT 0, "
        "new_count INT NOT NULL DEFAULT 0)",

        f"CREATE INDEX IF NOT EXISTS conversation_runs_owner_query_idx "
        f"ON {t('conversation_runs')} (npub, query_id, ran_at DESC)",

        f"CREATE TABLE IF NOT EXISTS {t('conversation_hits')} ("
        f"run_id UUID NOT NULL REFERENCES {t('conversation_runs')} (id) ON DELETE CASCADE, "
        f"lead_id UUID NOT NULL REFERENCES {t('conversations')} (id) ON DELETE CASCADE, "
        "PRIMARY KEY (run_id, lead_id))",

        f"CREATE INDEX IF NOT EXISTS conversation_hits_lead_idx "
        f"ON {t('conversation_hits')} (lead_id)",

        # Each patron's labeled Nostr agent (see db/nostr_agents.py). One row per
        # patron; the private key exists here only as VaultCipher ciphertext.
        # `pubkey_hex` is UNIQUE so two patrons can never share a signer.
        f"CREATE TABLE IF NOT EXISTS {t('nostr_agents')} ("
        "npub TEXT PRIMARY KEY, "
        "pubkey_hex TEXT NOT NULL UNIQUE, "
        "nsec_ciphertext TEXT NOT NULL, "
        "nip05 TEXT, "
        "name TEXT NOT NULL, "
        "display_name TEXT NOT NULL, "
        "about TEXT NOT NULL, "
        "picture TEXT, "
        "lud16 TEXT, "
        "relays JSONB NOT NULL DEFAULT '[]'::jsonb, "
        "profile_event_id TEXT, "
        "relay_list_event_id TEXT, "
        "dm_relay_list_event_id TEXT, "
        "created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), "
        "updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
        # The agent's Lightning address (NIP-57 lud16) for receiving zaps; rows
        # created before it existed gain the nullable column here.
        f"ALTER TABLE {t('nostr_agents')} ADD COLUMN IF NOT EXISTS lud16 TEXT",
        # Kind 10050 (NIP-17 DM inbox relays). Existing agents gain the column
        # here; a NULL id means the inbox list still needs publishing.
        f"ALTER TABLE {t('nostr_agents')} ADD COLUMN IF NOT EXISTS dm_relay_list_event_id TEXT",

        # Leads once carried the single query that found them first. Move that
        # into one run per (patron, query) and drop the column. Runs once.
        _query_id_backfill(t),
    ]
    for stmt in stmts:
        try:
            await vault._execute(stmt)
        except Exception as e:
            logger.error("Schema DDL failed: %s\nSQL: %s", e, stmt[:200])


async def execute(query: str, *args: Any) -> dict[str, Any]:
    v = await _get_vault()
    q = _qualify(query)
    logger.debug("execute: %s | args=%s", q[:150], list(args)[:3])
    return await v._execute(q, list(args))


async def fetch(query: str, *args: Any) -> list[dict[str, Any]]:
    result = await execute(query, *args)
    return result.get("rows", [])


async def fetchrow(query: str, *args: Any) -> dict[str, Any] | None:
    rows = await fetch(query, *args)
    return rows[0] if rows else None
