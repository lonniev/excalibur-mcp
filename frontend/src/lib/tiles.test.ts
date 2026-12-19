// X-influencer names on the Wallet tiles, and the same names on credit
// tranches — with Quote for a custom amount and an hourglass when a tranche
// expires within a day.
// Run with: node --experimental-strip-types --test frontend/src/lib/tiles.test.ts

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createServer, type ViteDevServer } from "vite";
import type { CreditTranche } from "@tollbooth-dpyc/web";
import type { DecorateTile, DecorateTranche } from "@tollbooth-dpyc/web/react";
import { registerExcalibur } from "../i18n/index.ts";

type Tiles = {
  decorateTile: DecorateTile;
  decorateTranche: DecorateTranche;
  expiresWithin24h: (expiresAt: string | null, now?: number) => boolean;
};

const HOUR = 60 * 60 * 1000;
const NOW = Date.parse("2026-12-19T20:00:00Z");

let vite: ViteDevServer | undefined;
let tiles: Tiles;

function tranche(amount: number, expiresAt: string | null): CreditTranche {
  return {
    id: "t1",
    amount_sats: amount,
    remaining_sats: amount,
    expires_at: expiresAt,
    created_at: null,
  };
}

function markHtml(mark: unknown): string {
  return renderToStaticMarkup(mark as ReactElement);
}

before(async () => {
  await registerExcalibur();
  vite = await createServer({
    root: new URL("../..", import.meta.url).pathname,
    server: { middlewareMode: true },
    appType: "custom",
    logLevel: "error",
  });
  tiles = (await vite.ssrLoadModule("/src/lib/tiles.tsx")) as Tiles;
});

after(async () => {
  await vite?.close();
});

describe("expiresWithin24h", () => {
  it("is false when there is no expiry", () => {
    assert.equal(tiles.expiresWithin24h(null, NOW), false);
  });
  it("is false more than a day out", () => {
    assert.equal(tiles.expiresWithin24h(new Date(NOW + 25 * HOUR).toISOString(), NOW), false);
  });
  it("is true within a day, and when already due", () => {
    assert.equal(tiles.expiresWithin24h(new Date(NOW + 23 * HOUR).toISOString(), NOW), true);
    assert.equal(tiles.expiresWithin24h(new Date(NOW).toISOString(), NOW), true);
    assert.equal(tiles.expiresWithin24h(new Date(NOW - HOUR).toISOString(), NOW), true);
  });
  it("is false for junk dates", () => {
    assert.equal(tiles.expiresWithin24h("not a date", NOW), false);
  });
});

describe("decorateTile", () => {
  it("names each preset amount for its X-influencer tier", () => {
    assert.equal(tiles.decorateTile(100)?.name, "Spark");
    assert.equal(tiles.decorateTile(500)?.name, "Thread");
    assert.equal(tiles.decorateTile(1_000)?.name, "Reach");
    assert.equal(tiles.decorateTile(5_000)?.name, "Viral");
    assert.equal(tiles.decorateTile(25_000)?.name, "Mainstage");
  });
  it("leaves a custom amount undecorated on the tiles", () => {
    assert.equal(tiles.decorateTile(7_500), undefined);
  });
  it("draws an aria-hidden mark for each preset", () => {
    for (const sats of [100, 500, 1_000, 5_000, 25_000]) {
      const html = markHtml(tiles.decorateTile(sats)?.mark);
      assert.match(html, /aria-hidden="true"/);
      assert.match(html, /<svg /);
      assert.doesNotMatch(html, /tb-wallet-mark-soon/);
    }
  });
});

describe("decorateTranche", () => {
  it("uses the same names as the tiles, and Quote for a custom amount", () => {
    const far = new Date(Date.now() + 48 * HOUR).toISOString();
    assert.equal(tiles.decorateTranche(tranche(100, far))?.name, "Spark");
    assert.equal(tiles.decorateTranche(tranche(500, far))?.name, "Thread");
    assert.equal(tiles.decorateTranche(tranche(1_000, far))?.name, "Reach");
    assert.equal(tiles.decorateTranche(tranche(5_000, far))?.name, "Viral");
    assert.equal(tiles.decorateTranche(tranche(25_000, far))?.name, "Mainstage");
    assert.equal(tiles.decorateTranche(tranche(750, far))?.name, "Quote");
  });
  it("adds an hourglass when the tranche expires within a day", () => {
    const due = new Date(Date.now() + HOUR).toISOString();
    const far = new Date(Date.now() + 48 * HOUR).toISOString();
    assert.match(markHtml(tiles.decorateTranche(tranche(100, due))?.mark), /tb-wallet-mark-soon/);
    assert.match(markHtml(tiles.decorateTranche(tranche(100, new Date(Date.now() - HOUR).toISOString()))?.mark), /tb-wallet-mark-soon/);
    assert.doesNotMatch(markHtml(tiles.decorateTranche(tranche(100, far))?.mark), /tb-wallet-mark-soon/);
    assert.doesNotMatch(markHtml(tiles.decorateTranche(tranche(1_000, null))?.mark), /tb-wallet-mark-soon/);
    assert.match(markHtml(tiles.decorateTranche(tranche(750, due))?.mark), /tb-wallet-mark-soon/);
  });
});
