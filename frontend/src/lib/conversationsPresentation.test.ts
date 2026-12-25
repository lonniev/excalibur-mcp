// Pure-logic tests for the Leads page presentation.
// Run with: node --experimental-strip-types --test frontend/src/lib/conversationsPresentation.test.ts

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { registerExcalibur } from "../i18n/index.ts";
import {
  ALL_LEADS, compactCount, queryChannelOf, runSummary, savedQueryDirty, scoreTone, sourceNames, statusCounts, STATUSES, viewStatuses,
} from "./conversationsPresentation.ts";

await registerExcalibur();

describe("viewStatuses", () => {
  it("keeps the working list to open leads and shows a search's results whole", () => {
    assert.deepEqual(viewStatuses(ALL_LEADS), ["new", "seen"]);
    assert.deepEqual(viewStatuses({ kind: "query", queryId: "q" }), [...STATUSES]);
    assert.deepEqual(viewStatuses({ kind: "run", runId: "r", label: "mcp" }), [...STATUSES]);
  });
});

describe("savedQueryDirty", () => {
  it("flags a text or channel change against the saved row", () => {
    const saved = { query: "MCP OR tool", channel: "x" as const };
    assert.equal(queryChannelOf("x"), "x");
    assert.equal(queryChannelOf(undefined), "nostr");
    assert.equal(savedQueryDirty(saved, "MCP OR tool", "x"), false);
    assert.equal(savedQueryDirty(saved, "MCP OR tool", "nostr"), true);
    assert.equal(savedQueryDirty(saved, "MCP", "x"), true);
  });
});

describe("sourceNames", () => {
  it("names every saved query that found a lead, else ad hoc", () => {
    const queries = [{ id: "a", name: "MCP" }, { id: "b", name: "Lightning" }];
    assert.equal(sourceNames(["a", "b"], queries), "MCP, Lightning");
    assert.equal(sourceNames(["gone"], queries), "ad hoc");
    assert.equal(sourceNames([], queries), "ad hoc");
  });
});

describe("scoreTone", () => {
  it("bands at 60 and 30", () => {
    assert.equal(scoreTone(100), "hot");
    assert.equal(scoreTone(60), "hot");
    assert.equal(scoreTone(59), "warm");
    assert.equal(scoreTone(30), "warm");
    assert.equal(scoreTone(29), "cool");
    assert.equal(scoreTone(0), "cool");
  });
});

describe("statusCounts", () => {
  it("tallies every status and keeps zeros", () => {
    const counts = statusCounts([
      { status: "new" }, { status: "new" }, { status: "engaged" },
    ]);
    assert.deepEqual(counts, { new: 2, seen: 0, engaged: 1, dismissed: 0 });
    assert.deepEqual(Object.keys(counts), [...STATUSES]);
  });
});

describe("compactCount", () => {
  it("shortens thousands and millions, keeps small numbers, dashes null", () => {
    assert.equal(compactCount(980), "980");
    assert.equal(compactCount(1000), "1k");
    assert.equal(compactCount(12345), "12.3k");
    assert.equal(compactCount(2_000_000), "2M");
    assert.equal(compactCount(null), "—");
  });
});

describe("runSummary", () => {
  it("reads counts and names the truncation", () => {
    assert.equal(runSummary({ posts_read: 120, new: 7, refreshed: 3 }), "120 read · 7 new · 3 refreshed");
    assert.match(runSummary({ posts_read: 1, truncated_reason: "rate_limited" }), /X paused us/);
    assert.match(runSummary({ posts_read: 300, truncated_reason: "max_posts" }), /more available/);
    assert.equal(runSummary({}), "0 read · 0 new · 0 refreshed");
  });
});

import {
  DEFAULT_WEIGHTS, lastRunLabel, mergedWeights, weightOverrides, weightsProblem, WEIGHT_FIELDS,
} from "./conversationsPresentation.ts";

describe("weights", () => {
  it("every editor field has a default and vice versa", () => {
    assert.deepEqual(WEIGHT_FIELDS.map((f) => f.key).sort(), Object.keys(DEFAULT_WEIGHTS).sort());
  });
  it("merges overrides over defaults and sends back only the diff", () => {
    const shown = mergedWeights({ need: 10 });
    assert.equal(shown.need, 10);
    assert.equal(shown.band, 15);
    assert.deepEqual(weightOverrides(shown), { need: 10 });
    assert.deepEqual(weightOverrides(mergedWeights(null)), {});
  });
  it("refuses out-of-bounds, non-integers and an inverted band", () => {
    assert.equal(weightsProblem(mergedWeights(null)), null);
    assert.match(weightsProblem(mergedWeights({ need: 101 })) ?? "", /between/);
    assert.match(weightsProblem({ ...mergedWeights(null), need: 1.5 }) ?? "", /whole number/);
    assert.match(weightsProblem(mergedWeights({ followers_min: 30000 })) ?? "", /Band from/);
  });
});

describe("lastRunLabel", () => {
  it("names never, relative time, and posts read", () => {
    const now = Date.parse("2026-10-04T12:00:00Z");
    assert.equal(lastRunLabel(null, null, now), "never");
    assert.equal(lastRunLabel("2026-10-04T11:58:30Z", 54, now), "2 min ago · 54 read");
    assert.equal(lastRunLabel("2026-10-04 09:00:00+00", null, now), "3 h ago");
    assert.equal(lastRunLabel("2026-10-01T12:00:00Z", 0, now), "3 d ago · 0 read");
  });
});

import { normalizePgTimestamp } from "./conversationsPresentation.ts";

describe("normalizePgTimestamp", () => {
  it("turns Neon's Postgres text into something Date.parse accepts", () => {
    assert.equal(normalizePgTimestamp("2026-10-04 19:21:02.344888+00"), "2026-10-04T19:21:02.344888+00:00");
    assert.equal(normalizePgTimestamp("2026-10-04T19:21:02Z"), "2026-10-04T19:21:02Z");
    assert.equal(normalizePgTimestamp("2026-10-04T19:21:02+05:30"), "2026-10-04T19:21:02+05:30");
    assert.ok(!Number.isNaN(Date.parse(normalizePgTimestamp("2026-10-04 19:21:02.344888+00"))));
  });
});

import { replyCharsLeft, REPLY_MAX } from "./conversationsPresentation.ts";

describe("replyCharsLeft", () => {
  it("counts code points, trims, and goes negative past the limit", () => {
    assert.equal(replyCharsLeft(""), REPLY_MAX);
    assert.equal(replyCharsLeft("  hi  "), REPLY_MAX - 2);
    assert.equal(replyCharsLeft("\u{1F41D}\u{1F41D}"), REPLY_MAX - 2);
    assert.equal(replyCharsLeft("x".repeat(281)), -1);
  });
});

import {
  leadAuthorUrl, leadChannel, leadOpenLabel, leadOpenUrl, leadReplyUrl, replyIntentUrl,
} from "./conversationsPresentation.ts";

describe("replyIntentUrl", () => {
  it("prefills in_reply_to and the text, URL-encoded", () => {
    const u = new URL(replyIntentUrl("123", "hi there & thanks"));
    assert.equal(u.origin + u.pathname, "https://x.com/intent/post");
    assert.equal(u.searchParams.get("in_reply_to"), "123");
    assert.equal(u.searchParams.get("text"), "hi there & thanks");
  });
});

describe("lead open links", () => {
  const nostr = {
    channel: "nostr" as const,
    url: "https://njump.me/nevent1qqstest",
    nevent: "nevent1qqstest",
    native_id: "ab".repeat(32),
    author_npub: "npub1authorauthorauthorauthorauthorauthorauthorauthorm9z0",
    reply_url: "https://njump.me/nevent1reply",
    reply_native_id: "cd".repeat(32),
  };
  const leaked = {
    ...nostr,
    url: "https://x.com/ann/status/None",
    reply_url: "https://x.com/i/status/999",
  };
  const xLead = {
    channel: "x" as const,
    url: "https://x.com/ann/status/5",
    tweet_id: "5",
    reply_url: "https://x.com/i/status/9",
  };

  it("sends Nostr leads to njump.me and never to x.com", () => {
    assert.equal(leadChannel(nostr), "nostr");
    assert.equal(leadOpenUrl(nostr), "https://njump.me/nevent1qqstest");
    assert.equal(leadAuthorUrl(nostr), `https://njump.me/${nostr.author_npub}`);
    assert.equal(leadReplyUrl(nostr), "https://njump.me/nevent1reply");
    assert.equal(leadOpenLabel(nostr), "ui.conversationsPage.openOnNostr");
    assert.equal(leadOpenUrl(leaked).startsWith("https://njump.me/"), true);
    assert.equal(leadOpenUrl(leaked).includes("x.com"), false);
    assert.equal(leadReplyUrl(leaked)?.startsWith("https://njump.me/"), true);
    assert.equal((leadReplyUrl(leaked) ?? "").includes("x.com"), false);
  });

  it("keeps X leads on x.com with the Open on X label", () => {
    assert.equal(leadChannel(xLead), "x");
    assert.equal(leadOpenUrl(xLead), "https://x.com/ann/status/5");
    assert.equal(leadAuthorUrl(xLead), "https://x.com/ann/status/5");
    assert.equal(leadReplyUrl(xLead), "https://x.com/i/status/9");
    assert.equal(leadOpenLabel(xLead), "ui.conversationsPage.openOnX");
  });
});
