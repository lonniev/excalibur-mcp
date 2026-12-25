// The Posts Manager editor must stay interactive: loading a post once must not
// re-apply it on every state change (which reset the channel chips and every
// other edit the moment it was made).
// Run with: node --experimental-strip-types --test frontend/src/components/ContentEditorPage.channels.test.ts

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
const toolCalls: string[] = [];

const POST = {
  post_id: "p1",
  status: "ready",
  title: "Tollbooth DPYC vs Stripe Billing KYC (article promo)",
  doc: {
    blocks: [{ id: "b1", text: "Stripe Billing and Tollbooth DPYC both put a price on usage.", flags: [] }],
    channels: { x: true, nostr: false },
  },
  text_cache: "Stripe Billing and Tollbooth DPYC both put a price on usage.",
  publish_at: null,
  recurrence: { freq: "weekly", interval: 1 },
  cease_at: null,
  tweet_url: null,
  template_id: null,
  updated_at: "2026-12-24T12:00:00Z",
};

function answer(rawTool: string): unknown {
  const tool = rawTool.replace(/^excalibur_/, "");
  switch (tool) {
    case "get_post":
      return POST;
    case "list_posts":
      return { posts: [{ post_id: "p1", status: "ready", excerpt: "x", publish_at: null, updated_at: POST.updated_at }], total: 1 };
    case "get_nostr_agent":
      return {
        success: true,
        provisioned: true,
        nip05: "lonnie-excalibur@tollbooth-dpyc.org",
        agent_npub: "npub1agent",
        profile_event_id: "abc",
        relay_list_event_id: "def",
      };
    case "session_status":
      return { success: true, lifecycle: "ready", upstream_oauth: { has_access_token: true, access_token_expires_in_seconds: 3600 } };
    case "get_voice":
      return { profile: "", bans: [] };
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
    const name = msg.params?.name ?? "";
    toolCalls.push(name);
    result = { content: [{ type: "text", text: JSON.stringify(answer(name)) }], structuredContent: answer(name) };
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

async function settle(n = 15): Promise<void> {
  for (let i = 0; i < n; i++) await flush();
}

function chip(label: string): HTMLButtonElement {
  const btn = [...document.querySelectorAll("button[aria-pressed]")].find((b) =>
    (b.textContent ?? "").trim().startsWith(label),
  ) as HTMLButtonElement | undefined;
  assert.ok(btn, "chip " + label + " missing: " + document.body.textContent?.slice(0, 300));
  return btn;
}

async function click(el: HTMLElement): Promise<void> {
  await act(async () => {
    el.click();
  });
  await settle(5);
}

before(async () => {
  window = new Window({ url: "https://excalibur.test/post/p1" });
  const g = globalThis as typeof globalThis & Record<string, unknown>;
  const set = (name: string, value: unknown) => Object.defineProperty(g, name, { value, configurable: true, writable: true });
  set("location", window.location);
  for (const k of ["window", "document", "navigator", "HTMLElement", "HTMLButtonElement", "HTMLInputElement", "HTMLTextAreaElement", "HTMLAnchorElement", "Node", "MutationObserver", "localStorage", "sessionStorage", "Event", "MouseEvent", "CustomEvent", "SVGElement", "Element", "DocumentFragment", "Text"]) {
    if ((window as unknown as Record<string, unknown>)[k] !== undefined) set(k, (window as unknown as Record<string, unknown>)[k]);
  }
  set("getComputedStyle", window.getComputedStyle.bind(window));
  set("requestAnimationFrame", (cb: FrameRequestCallback) => window!.setTimeout(() => cb(Date.now()), 0));
  set("IS_REACT_ACT_ENVIRONMENT", true);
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
  app = (await vite.ssrLoadModule("/test/editorHarness.tsx")) as Harness;
});

after(async () => {
  await act(async () => app?.unmount());
  await vite?.close();
  window?.close();
});

beforeEach(async () => {
  await act(async () => app?.unmount());
  document.body.innerHTML = '<div id="root"></div>';
  toolCalls.length = 0;
  await app?.boot();
});

function titleInput(): HTMLInputElement {
  const inputs = [...document.querySelectorAll("input")] as HTMLInputElement[];
  const el = inputs.find((i) => i.value.startsWith("Tollbooth DPYC vs Stripe") || i.placeholder.toLowerCase().includes("title"));
  assert.ok(el, "title input missing; inputs=" + inputs.map((i) => JSON.stringify([i.value, i.placeholder])).join(","));
  return el;
}

async function typeTitle(value: string): Promise<void> {
  const input = titleInput();
  const setter = Object.getOwnPropertyDescriptor(window!.HTMLInputElement.prototype, "value")!.set!;
  await act(async () => {
    setter.call(input, value);
    input.dispatchEvent(new window!.Event("input", { bubbles: true }));
  });
  await settle(5);
}

const getPostCalls = () => toolCalls.filter((t) => t.endsWith("get_post")).length;

describe("Posts Manager channel chips", () => {
  it("loads an existing post once and settles instead of re-applying it", { timeout: 20000 }, async () => {
    await act(async () => app!.mount("/post/p1"));
    await settle();
    assert.match(document.body.textContent ?? "", /Stripe Billing and Tollbooth DPYC/);
    assert.equal(getPostCalls(), 1, "calls=" + toolCalls.join(","));
    assert.equal(chip("X").getAttribute("aria-pressed"), "true");
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "false");
  });

  it("lets the channel chips be switched on an existing post", { timeout: 20000 }, async () => {
    await act(async () => app!.mount("/post/p1"));
    await settle();

    await click(chip("Nostr"));
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "true", "Nostr chip did not turn on");
    assert.equal(chip("X").getAttribute("aria-pressed"), "true", "X chip should stay on");

    await click(chip("X"));
    assert.equal(chip("X").getAttribute("aria-pressed"), "false", "X chip did not turn off");
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "true");

    assert.equal(getPostCalls(), 1, "switching channels reloaded the post: " + toolCalls.join(","));
  });

  it("keeps a title edit made after switching channels", { timeout: 20000 }, async () => {
    await act(async () => app!.mount("/post/p1"));
    await settle();
    await click(chip("Nostr"));
    await typeTitle("Edited title");
    assert.equal(titleInput().value, "Edited title");
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "true", "channel choice was reset by a later edit");
  });

  it("lets a new post switch channels too", { timeout: 20000 }, async () => {
    await act(async () => app!.mount("/new"));
    await settle();
    // A new post defaults to Nostr only (the agent is provisioned).
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "true");
    assert.equal(chip("X").getAttribute("aria-pressed"), "false");
    await click(chip("X"));
    assert.equal(chip("X").getAttribute("aria-pressed"), "true", "X chip did not turn on");
    await click(chip("Nostr"));
    assert.equal(chip("Nostr").getAttribute("aria-pressed"), "false", "Nostr chip did not turn off");
    assert.equal(chip("X").getAttribute("aria-pressed"), "true");
  });
});
