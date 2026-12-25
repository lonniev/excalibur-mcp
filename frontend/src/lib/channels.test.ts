// Pure-logic tests for the channel registry.
// Run with: node --experimental-strip-types --test frontend/src/lib/channels.test.ts

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  CHANNELS,
  channelsFilterParam,
  channelsFromDoc,
  defaultChannelsForNewPost,
  initialChannels,
  loadDefaultChannels,
  nostrOptionsFromDoc,
  parseHashtagInput,
  saveDefaultChannels,
  serializeNostrOptions,
  nostrLink,
  nostrPostUrl,
  withChannels,
  xStatusUrl,
  type PreferenceStore,
} from "./channels.ts";

function memStore(): PreferenceStore & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    getItem: (k) => data.get(k) ?? null,
    setItem: (k, v) => void data.set(k, v),
    removeItem: (k) => void data.delete(k),
  };
}

const connected = { state: "connected" as const, identity: "agent" };
const disconnected = { state: "disconnected" as const, identity: "" };

describe("CHANNELS", () => {
  it("lists Nostr first, then X", () => {
    assert.deepEqual(CHANNELS.map((c) => c.id), ["nostr", "x"]);
  });
});

describe("defaultChannelsForNewPost", () => {
  it("defaults to Nostr only when Nostr is connected, never forcing X", () => {
    assert.deepEqual(defaultChannelsForNewPost(null, { nostr: connected, x: connected }), { x: false, nostr: true });
  });
  it("defaults to Nostr when nothing is connected", () => {
    assert.deepEqual(defaultChannelsForNewPost(null, { nostr: disconnected, x: disconnected }), { x: false, nostr: true });
  });
  it("uses X only when X is the one connected channel", () => {
    assert.deepEqual(defaultChannelsForNewPost(null, { nostr: disconnected, x: connected }), { x: true, nostr: false });
  });
  it("honors the patron's saved default, including X if they chose it", () => {
    assert.deepEqual(defaultChannelsForNewPost({ x: true, nostr: true }, { nostr: connected, x: connected }), { x: true, nostr: true });
    assert.deepEqual(defaultChannelsForNewPost({ x: true, nostr: false }, { nostr: connected, x: connected }), { x: true, nostr: false });
  });
  it("ignores a saved default that enables nothing", () => {
    assert.deepEqual(defaultChannelsForNewPost({ x: false, nostr: false }, { nostr: connected, x: connected }), { x: false, nostr: true });
  });
});

describe("per-patron persistence", () => {
  it("stores defaults per npub", () => {
    const store = memStore();
    saveDefaultChannels("npubA", { x: false, nostr: true }, store);
    saveDefaultChannels("npubB", { x: true, nostr: true }, store);
    assert.deepEqual(loadDefaultChannels("npubA", store), { x: false, nostr: true });
    assert.deepEqual(loadDefaultChannels("npubB", store), { x: true, nostr: true });
    assert.equal(loadDefaultChannels("npubC", store), null);
  });
  it("never saves an empty selection and survives corrupt storage", () => {
    const store = memStore();
    saveDefaultChannels("npubA", { x: false, nostr: false }, store);
    assert.equal(loadDefaultChannels("npubA", store), null);
    store.setItem("excalibur:channel-defaults:npubA", "{not json");
    assert.equal(loadDefaultChannels("npubA", store), null);
  });
});

describe("channelsFilterParam", () => {
  it("omits the filter when none or every channel is selected", () => {
    assert.equal(channelsFilterParam(new Set()), undefined);
    assert.equal(channelsFilterParam(new Set(["nostr", "x"])), undefined);
  });
  it("joins a strict subset in registry order", () => {
    assert.equal(channelsFilterParam(new Set(["nostr"])), "nostr");
    assert.equal(channelsFilterParam(new Set(["x"])), "x");
  });
});

describe("doc.channels", () => {
  it("reads stored channels", () => {
    assert.deepEqual(channelsFromDoc({ blocks: [], channels: { x: false, nostr: true } }), { x: false, nostr: true });
    assert.deepEqual(channelsFromDoc({ channels: { nostr: true } }), { x: false, nostr: true });
  });
  it("returns null for a legacy doc, an empty selection, or unknown keys", () => {
    assert.equal(channelsFromDoc({ blocks: [] }), null);
    assert.equal(channelsFromDoc({ channels: { x: false, nostr: false } }), null);
    assert.equal(channelsFromDoc({ channels: { x: true, telegram: true } }), null);
  });
  it("keeps a stored post's own channels, and a legacy post X-only", () => {
    const st = { nostr: connected, x: connected };
    assert.deepEqual(initialChannels({ isNew: false, doc: { channels: { x: false, nostr: true } }, saved: null, statuses: st }), { x: false, nostr: true });
    assert.deepEqual(initialChannels({ isNew: false, doc: { blocks: [] }, saved: { x: false, nostr: true }, statuses: st }), { x: true, nostr: false });
    assert.deepEqual(initialChannels({ isNew: true, doc: null, saved: null, statuses: st }), { x: false, nostr: true });
  });
});

describe("doc.nostr", () => {
  it("normalizes stored options and drops unknown keys", () => {
    const o = nostrOptionsFromDoc({ nostr: { kind: 30023, title: " T ", hashtags: ["#Bitcoin", "bitcoin"], bogus: 1 } });
    assert.equal(o.kind, 30023);
    assert.equal(o.title, " T ");
    assert.deepEqual(o.hashtags, ["bitcoin"]);
    assert.equal(nostrOptionsFromDoc({}).kind, 1);
  });
  it("serializes only known, non-empty keys, aligned with nostr_post.py", () => {
    assert.equal(serializeNostrOptions({ kind: 1 }), undefined);
    assert.deepEqual(
      serializeNostrOptions({ kind: 30023, title: "Hi", teaser: " ", hashtags: ["Nostr"], d: "slug", image: "https://x/y.png" }),
      { kind: 30023, title: "Hi", image: "https://x/y.png", d: "slug", hashtags: ["nostr"] },
    );
    assert.deepEqual(
      serializeNostrOptions({
        kind: 1,
        image: "https://excalibur.tollbooth-dpyc.com/media/aa.png",
        imeta: { url: "https://excalibur.tollbooth-dpyc.com/media/aa.png", m: "image/png", x: "aa" },
      }),
      {
        image: "https://excalibur.tollbooth-dpyc.com/media/aa.png",
        imeta: { url: "https://excalibur.tollbooth-dpyc.com/media/aa.png", m: "image/png", x: "aa" },
      },
    );
  });
  it("parses typed hashtags", () => {
    assert.deepEqual(parseHashtagInput("#Bitcoin, sound-money  nostr"), ["bitcoin", "sound-money", "nostr"]);
  });
  it("withChannels writes channels and keeps other doc keys", () => {
    const doc = withChannels({ blocks: [{ text: "a" }] }, { x: false, nostr: true }, { kind: 30023, title: "T" });
    assert.deepEqual(doc, { blocks: [{ text: "a" }], channels: { x: false, nostr: true }, nostr: { kind: 30023, title: "T" } });
    const plain = withChannels({ blocks: [], nostr: { kind: 30023 } }, { x: true, nostr: false }, { kind: 1 });
    assert.deepEqual(plain, { blocks: [], channels: { x: true, nostr: false } });
  });
});

describe("public post links", () => {
  it("opens Nostr posts on njump.me and X posts on x.com", () => {
    assert.equal(nostrLink("nevent1abc"), "https://njump.me/nevent1abc");
    assert.equal(nostrPostUrl({ nostr_naddr: "naddr1article", nostr_event_id: "ab".repeat(32) }), "https://njump.me/naddr1article");
    assert.equal(nostrPostUrl({ nostr_event_id: "cd".repeat(32) }), `https://njump.me/${"cd".repeat(32)}`);
    assert.equal(xStatusUrl("123"), "https://x.com/i/status/123");
  });
});
