// Leads page: Nostr rows open on njump.me with "Open on Nostr"; X rows keep
// "Open on X" and x.com. Run with:
// node --experimental-strip-types --test frontend/src/components/ConversationsPage.links.test.ts

import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { Window } from "happy-dom";
import { act } from "react";
import { createServer, type ViteDevServer } from "vite";

interface Harness {
  boot: () => Promise<void>;
  mount: (path: string) => void;
  unmount: () => void;
}

let vite: ViteDevServer | undefined;
let app: Harness | undefined;
let window: Window | undefined;

const NOSTR_LEAD = {
  id: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
  query_ids: [],
  query_text: "mcp",
  conversation_id: "ab".repeat(32),
  tweet_id: null,
  author_id: "cd".repeat(32),
  author_username: "ann",
  author_followers: null,
  author_location: null,
  text: "how do I run an MCP server on Nostr?",
  posted_at: "2026-12-25T12:00:00Z",
  reply_count: 0,
  like_count: 1,
  is_reply: false,
  has_media: false,
  score: 70,
  signals: ["need"],
  status: "new",
  found_at: "2026-12-25T12:00:00Z",
  last_seen_at: "2026-12-25T12:00:00Z",
  status_at: null,
  reply_tweet_id: null,
  replied_at: "2026-12-25T13:00:00Z",
  url: "https://njump.me/nevent1nostrlead",
  reply_url: "https://njump.me/nevent1nostrreply",
  channel: "nostr",
  native_id: "ab".repeat(32),
  nevent: "nevent1nostrlead",
  author_npub: "npub1nostrauthornostrauthornostrauthornostrauthornosq0",
  author_url: "https://njump.me/npub1nostrauthornostrauthornostrauthornostrauthornosq0",
  author_nip05: "ann@example.com",
  reply_native_id: "ef".repeat(32),
};

const X_LEAD = {
  ...NOSTR_LEAD,
  id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
  conversation_id: "5",
  tweet_id: "5",
  author_username: "bob",
  author_followers: 1200,
  text: "anyone know how this works on X?",
  url: "https://x.com/bob/status/5",
  reply_url: "https://x.com/i/status/9",
  channel: "x",
  native_id: "5",
  nevent: null,
  author_npub: null,
  author_url: null,
  author_nip05: null,
  reply_native_id: null,
};

function answer(rawTool: string): unknown {
  const tool = rawTool.replace(/^excalibur_/, "");
  switch (tool) {
    case "list_conversation_queries":
      return { success: true, queries: [] };
    case "list_conversations":
      return { success: true, conversations: [NOSTR_LEAD, X_LEAD], total: 2, page: 0, page_size: 25 };
    case "session_status":
      return { success: true, lifecycle: "ready", upstream_oauth: { has_access_token: true, access_token_expires_in_seconds: 3600 } };
    default:
      return { success: true };
  }
}

function rpc(body: string): Response | null {
  let msg: { id?: unknown; method?: string; params?: { name?: string } };
  try {
    msg = JSON.parse(body);
  } catch {
    return null;
  }
  const headers = { "Content-Type": "application/json" };
  if (msg.id === undefined) return new Response(null, { status: 202 });
  let result: unknown;
  if (msg.method === "initialize") {
    result = { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "stub", version: "0" } };
  } else if (msg.method === "tools/call") {
    const payload = answer(msg.params?.name ?? "");
    result = { content: [{ type: "text", text: JSON.stringify(payload) }], structuredContent: payload };
  } else {
    result = {};
  }
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result }), { status: 200, headers });
}

async function flush(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 5));
  });
}

async function waitFor(pred: () => boolean, label: string): Promise<void> {
  for (let i = 0; i < 50; i++) {
    if (pred()) {
      await flush();
      return;
    }
    await flush();
  }
  assert.fail(`${label}: body=${document.body.textContent?.slice(0, 800)}`);
}

before(async () => {
  window = new Window({ url: "https://excalibur.test/conversations" });
  const g = globalThis as typeof globalThis & Record<string, unknown>;
  const set = (name: string, value: unknown) => Object.defineProperty(g, name, { value, configurable: true, writable: true });
  set("location", window.location);
  for (const k of ["window", "document", "navigator", "HTMLElement", "HTMLButtonElement", "HTMLInputElement", "HTMLTextAreaElement", "HTMLAnchorElement", "Node", "MutationObserver", "localStorage", "sessionStorage", "Event", "MouseEvent", "CustomEvent", "SVGElement", "Element", "DocumentFragment", "Text"]) {
    if ((window as unknown as Record<string, unknown>)[k] !== undefined) set(k, (window as unknown as Record<string, unknown>)[k]);
  }
  set("getComputedStyle", window.getComputedStyle.bind(window));
  set("requestAnimationFrame", (cb: FrameRequestCallback) => window!.setTimeout(() => cb(Date.now()), 0));
  set("IS_REACT_ACT_ENVIRONMENT", true);
  if (typeof window.matchMedia !== "function") {
    set("matchMedia", (query: string) => ({
      matches: false, media: query, addEventListener() {}, removeEventListener() {},
      addListener() {}, removeListener() {}, dispatchEvent() { return false; }, onchange: null,
    }));
  } else {
    set("matchMedia", window.matchMedia.bind(window));
  }
  set("fetch", async (input: unknown, init?: { body?: unknown; method?: string }) => {
    const url = typeof input === "string" ? input : ((input as { url?: string })?.url ?? String(input));
    if (url.includes("/mcp") && init?.body) {
      const res = rpc(String(init.body));
      if (res) return res;
    }
    return new Response("", { status: 404 });
  });
  vite = await createServer({
    root: new URL("../..", import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: "custom",
    logLevel: "error",
  });
  app = (await vite.ssrLoadModule("/test/leadsPageHarness.tsx")) as Harness;
});

after(async () => {
  await act(async () => app?.unmount());
  await vite?.close();
  window?.close();
});

beforeEach(async () => {
  await act(async () => app?.unmount());
  document.body.innerHTML = '<div id="root"></div>';
  await app?.boot();
});

describe("Leads open links", () => {
  it("renders Open on Nostr with njump.me for Nostr leads and Open on X for X leads", { timeout: 30000 }, async () => {
    await act(async () => app!.mount("/conversations"));
    await waitFor(() => (document.body.textContent ?? "").includes("how do I run an MCP server on Nostr?"), "leads loaded");

    const links = [...document.querySelectorAll("a")].map((a) => ({
      href: a.getAttribute("href") ?? "",
      text: (a.textContent ?? "").replace(/\s+/g, " ").trim(),
    }));
    const nostrOpen = links.filter((l) => l.text.includes("Open on Nostr"));
    const xOpen = links.filter((l) => l.text.includes("Open on X"));
    assert.ok(nostrOpen.length >= 1, "Nostr lead missing Open on Nostr: " + JSON.stringify(links));
    assert.ok(nostrOpen.every((l) => l.href.startsWith("https://njump.me/")), JSON.stringify(nostrOpen));
    assert.ok(nostrOpen.every((l) => !l.href.includes("x.com")), JSON.stringify(nostrOpen));
    assert.ok(xOpen.length >= 1, "X lead missing Open on X: " + JSON.stringify(links));
    assert.ok(xOpen.every((l) => l.href.includes("x.com")), JSON.stringify(xOpen));

    const nostrAuthor = links.find((l) => l.href === NOSTR_LEAD.author_url);
    assert.ok(nostrAuthor, "Nostr author link missing: " + JSON.stringify(links));
    assert.equal(nostrAuthor.href.includes("x.com"), false);

    const body = document.body.textContent ?? "";
    assert.equal(body.includes("Open on Nostr"), true);
    assert.equal(body.includes("Open on X"), true);
    assert.equal(body.includes("Open in X"), false);

    const nostrRow = [...document.querySelectorAll("tr")].find((tr) => (tr.textContent ?? "").includes(NOSTR_LEAD.text));
    assert.ok(nostrRow, "Nostr row missing");
    await act(async () => { nostrRow!.dispatchEvent(new window!.MouseEvent("click", { bubbles: true })); });
    await waitFor(() => (document.body.textContent ?? "").includes("open on Nostr"), "expanded Nostr reply link");
    const reply = [...document.querySelectorAll("a")].find((a) => (a.textContent ?? "").includes("open on Nostr"));
    assert.ok(reply, "Nostr reply link missing");
    assert.equal(reply!.getAttribute("href"), NOSTR_LEAD.reply_url);
  });
});
