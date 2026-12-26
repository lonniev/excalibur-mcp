-- eXcalibur MCP — canonical schema (documentation only).
--
-- This file is the authoritative DDL reference for eXcalibur's single domain
-- table. It is NOT executed by any migration runner. Schema is created lazily
-- at runtime via db/neon.py::_ensure_domain_schema, which uses the wheel's
-- NeonVault.vault._t() schema-prefix helper to keep each operator's tables in
-- its own Postgres role/schema.
--
-- Keep this file in lock-step with db/neon.py::_ensure_domain_schema.

-- Stored posts: the editable Doc (blocks + flags + voice + bans + schedule)
-- lives in `doc` as the single source of truth; `text_cache` is the FE-composed
-- text (blocks joined "\n\n") so the scheduler and list excerpts never have to
-- deserialize `doc`.
--
-- `doc` is AUTHORED state: it changes only when a human edits the post. The
-- publishing path must never write it. What a given firing built goes in
-- `render` — see the column comment below.
CREATE TABLE IF NOT EXISTS posts (
    id            UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    npub          TEXT        NOT NULL,        -- owner; access-control key
    status        TEXT        NOT NULL DEFAULT 'draft',  -- draft|scheduled|sent|archived
    title         TEXT,                        -- optional human label; falls back to first body line
    doc           JSONB       NOT NULL,        -- authored Doc (source of truth; human edits only)
    render        JSONB,                       -- THIS firing's resolved doc; cleared each recurrence
    x_call_at     TIMESTAMPTZ,                 -- a request MAY have reached X; absence ≠ "nothing sent"
    text_cache    TEXT,                        -- composed text (scheduler + excerpts)
    publish_at    TIMESTAMPTZ,                 -- first/next intended publish
    recurrence    JSONB,                       -- {"freq": "...", "interval": n} | null
    cease_at      TIMESTAMPTZ,                 -- stop republishing after; null = open
    last_sent_at  TIMESTAMPTZ,                 -- set by scheduler on each post_tweet
    tweet_url     TEXT,                        -- the live X URL of the last successful fire
    last_attempt_at     TIMESTAMPTZ,           -- when a fire was last tried
    last_attempt_reason TEXT,                  -- why it didn't post (machine code)
    last_attempt_detail TEXT,                  -- ...in the words of whatever refused
    template_id   UUID,                        -- sent occurrence → its recurring template's id
    client_req_id TEXT,                        -- idempotency: create dedup + last-applied update id
    nostr_event_id     TEXT,                   -- main Nostr event of the last publish (article or note)
    nostr_naddr        TEXT,                   -- NIP-19 naddr when that event is a kind-30023 article
    nostr_published_at TIMESTAMPTZ,            -- FIRST Nostr publish; NIP-23 keeps it across edits
    nostr_relays       JSONB,                  -- per-relay accept/reject of the last Nostr publish
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS posts_owner_idx ON posts (npub, status);

CREATE INDEX IF NOT EXISTS posts_due_idx ON posts (status, publish_at)
    WHERE status = 'scheduled';

-- Reverse link: list every sent occurrence fired from a recurring template.
CREATE INDEX IF NOT EXISTS posts_template_idx ON posts (npub, template_id)
    WHERE template_id IS NOT NULL;

-- Append-only post metrics. X non_public / organic fields are available only
-- ~30 days after authorship; Nostr counts are relay queries at the same
-- cadence. Never upsert. `channel` is x|nostr; `tweet_id` is set on X rows
-- and NULL on Nostr rows (`native_id` holds the tweet id or Nostr event id).
CREATE TABLE IF NOT EXISTS post_metrics_snapshot (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    post_id              UUID NOT NULL,
    tweet_id             TEXT,
    npub                 TEXT NOT NULL,
    captured_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    t_offset             INT NOT NULL DEFAULT 0,
    impressions          INT,
    likes                INT,
    replies              INT,
    reposts              INT,
    quotes               INT,
    bookmarks            INT,
    url_link_clicks      INT,
    user_profile_clicks  INT,
    link_placement       TEXT,
    snippet_ids          JSONB NOT NULL DEFAULT '[]',
    voice_id             TEXT,
    cadence_key          TEXT,
    raw                  JSONB,
    channel              TEXT NOT NULL DEFAULT 'x',
    native_id            TEXT,
    reactions            INT,
    zaps_count           INT,
    zaps_sats            BIGINT
);

CREATE INDEX IF NOT EXISTS post_metrics_owner_post_idx
    ON post_metrics_snapshot (npub, post_id, captured_at);

CREATE INDEX IF NOT EXISTS post_metrics_tweet_idx
    ON post_metrics_snapshot (tweet_id, captured_at);

-- Decaying-cadence harvest queue with dead-letter (status='dead').
CREATE TABLE IF NOT EXISTS metrics_harvest_job (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    post_id         UUID NOT NULL,
    tweet_id        TEXT,
    npub            TEXT NOT NULL,
    cadence_key     TEXT NOT NULL,
    due_at          TIMESTAMPTZ NOT NULL,
    sent_at         TIMESTAMPTZ NOT NULL,
    link_placement  TEXT,
    snippet_ids     JSONB NOT NULL DEFAULT '[]',
    voice_id        TEXT,
    status          TEXT NOT NULL DEFAULT 'pending',
    attempts        INT NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    channel         TEXT NOT NULL DEFAULT 'x',
    native_id       TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS metrics_harvest_post_channel_cadence_uniq
    ON metrics_harvest_job (post_id, channel, cadence_key);

CREATE INDEX IF NOT EXISTS metrics_harvest_due_idx
    ON metrics_harvest_job (due_at)
    WHERE status IN ('pending', 'harvesting');

-- One follower reading per patron per channel per UTC day (X keeps no history;
-- Nostr counts are harvested from kind-3 contact lists). Existing rows that
-- predate `channel` are backfilled as `x` and the primary key is widened in
-- `_ensure_domain_schema` so X and Nostr snapshots coexist.
CREATE TABLE IF NOT EXISTS follower_snapshot (
    npub         TEXT NOT NULL,
    channel      TEXT NOT NULL DEFAULT 'x',
    captured_on  DATE NOT NULL,
    followers    INT NOT NULL,
    following    INT,
    captured_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (npub, channel, captured_on)
);

-- Conversation leads: a patron's saved search selectors (no domain vocabulary
-- lives server-side) and the scored questioners each run found. `channel` is
-- x|nostr; `since_id` is X's watermark, `since_ts` is Nostr's unix cursor.
CREATE TABLE IF NOT EXISTS conversation_queries (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    npub                TEXT NOT NULL,
    name                TEXT NOT NULL,
    query               TEXT NOT NULL,
    weights             JSONB NOT NULL DEFAULT '{}',
    safe_defaults       BOOLEAN NOT NULL DEFAULT TRUE,
    since_id            TEXT,
    last_run_at         TIMESTAMPTZ,
    last_run_posts_read INT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    channel             TEXT NOT NULL DEFAULT 'x',
    since_ts            BIGINT
);

CREATE INDEX IF NOT EXISTS conversation_queries_owner_idx
    ON conversation_queries (npub, updated_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS conversation_queries_name_uniq
    ON conversation_queries (npub, lower(name));

-- One row per (patron, channel, conversation). `status` is the patron's and a
-- re-run never touches it. Historical X rows keep channel='x'; `native_id`
-- holds the tweet id or the Nostr event id. `tweet_id` is set on X rows only.
CREATE TABLE IF NOT EXISTS conversations (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    npub             TEXT NOT NULL,
    query_text       TEXT NOT NULL,
    conversation_id  TEXT NOT NULL,
    tweet_id         TEXT,
    author_id        TEXT NOT NULL,
    author_username  TEXT NOT NULL,
    author_followers INT,
    author_location  TEXT,
    text             TEXT NOT NULL,
    posted_at        TIMESTAMPTZ,
    reply_count      INT NOT NULL DEFAULT 0,
    like_count       INT NOT NULL DEFAULT 0,
    is_reply         BOOLEAN NOT NULL DEFAULT FALSE,
    has_media        BOOLEAN NOT NULL DEFAULT FALSE,
    score            SMALLINT NOT NULL DEFAULT 0,
    signals          JSONB NOT NULL DEFAULT '[]',
    status           TEXT NOT NULL DEFAULT 'new',
    found_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    status_at        TIMESTAMPTZ,
    reply_tweet_id   TEXT,
    replied_at       TIMESTAMPTZ,
    channel          TEXT NOT NULL DEFAULT 'x',
    native_id        TEXT,
    native_thread_id TEXT,
    author_npub      TEXT,
    author_nip05     TEXT,
    author_lud16     TEXT,
    reply_native_id  TEXT,
    reply_url        TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS conversations_owner_channel_conv_uniq
    ON conversations (npub, channel, conversation_id);

CREATE INDEX IF NOT EXISTS conversations_owner_score_idx
    ON conversations (npub, status, score DESC);

-- One row per search the patron ran: a saved query's run, or an ad hoc search
-- (query_id NULL). A hit says this run found that lead, so a thread two
-- queries both found shows under each of them. (Leads once carried a single
-- query_id; db/neon.py moves it into runs and drops the column.)
CREATE TABLE IF NOT EXISTS conversation_runs (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    npub        TEXT NOT NULL,
    query_id    UUID,
    query_text  TEXT NOT NULL,
    ran_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    posts_read  INT NOT NULL DEFAULT 0,
    new_count   INT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS conversation_runs_owner_query_idx
    ON conversation_runs (npub, query_id, ran_at DESC);

CREATE TABLE IF NOT EXISTS conversation_hits (
    run_id   UUID NOT NULL REFERENCES conversation_runs (id) ON DELETE CASCADE,
    lead_id  UUID NOT NULL REFERENCES conversations (id) ON DELETE CASCADE,
    PRIMARY KEY (run_id, lead_id)
);

CREATE INDEX IF NOT EXISTS conversation_hits_lead_idx
    ON conversation_hits (lead_id);

-- Each patron's labeled Nostr agent: the stable bot identity eXcalibur signs
-- Nostr posts with (kind 0 bot: true, NIP-65 relay list). The private key is
-- stored only as VaultCipher ciphertext sealed under the operator's key; the
-- plaintext never touches a column, a log, or a tool response.
CREATE TABLE IF NOT EXISTS nostr_agents (
    npub                TEXT        PRIMARY KEY,      -- the patron this agent posts for
    pubkey_hex          TEXT        NOT NULL UNIQUE,  -- the agent's public key (relay allowlist key)
    nsec_ciphertext     TEXT        NOT NULL,         -- VaultCipher(operator key) of the agent's key
    nip05               TEXT,                         -- e.g. lonnie-agent@tollbooth-dpyc.org
    name                TEXT        NOT NULL,
    display_name        TEXT        NOT NULL,
    about               TEXT        NOT NULL,         -- always says it is an automated agent
    picture             TEXT,
    relays              JSONB       NOT NULL DEFAULT '[]'::jsonb,  -- patron-chosen extra relays
    profile_event_id    TEXT,                         -- last kind 0 a relay accepted
    relay_list_event_id TEXT,                         -- last kind 10002 a relay accepted
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
