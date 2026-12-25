// Which Agentic Pay Lightning address the Nostr card suggests for zaps.
// Run with: node --experimental-strip-types --test frontend/src/lib/agenticPayLud16.test.ts

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { isExcaliburOrigin, pickAgenticPayLud16 } from "./agenticPayLud16.ts";

describe("pickAgenticPayLud16", () => {
  it("prefers the wallet paired with eXcalibur", () => {
    const pairings = [
      { origin_mcp: "taxsort-mcp", nwc_entry_id: "b", lud16: "other@coinos.io" },
      { origin_mcp: "excalibur-mcp", nwc_entry_id: "a", lud16: "me@coinos.io" },
    ];
    assert.equal(pickAgenticPayLud16(pairings, []), "me@coinos.io");
  });

  it("falls back to the paired entry's address when the pairing row has none", () => {
    const pairings = [{ origin_mcp: "excalibur-mcp", nwc_entry_id: "a" }];
    const entries = [
      { id: "a", lud16: "me@getalby.com" },
      { id: "b", lud16: "other@coinos.io" },
    ];
    assert.equal(pickAgenticPayLud16(pairings, entries), "me@getalby.com");
  });

  it("uses the one address the wallets agree on when eXcalibur has no pairing", () => {
    const entries = [
      { id: "a", lud16: "me@coinos.io" },
      { id: "b", lud16: null },
      { id: "c", lud16: "me@coinos.io" },
    ];
    assert.equal(pickAgenticPayLud16([], entries), "me@coinos.io");
  });

  it("suggests nothing when wallets disagree or none has an address", () => {
    assert.equal(
      pickAgenticPayLud16([], [
        { id: "a", lud16: "one@coinos.io" },
        { id: "b", lud16: "two@coinos.io" },
      ]),
      null,
    );
    assert.equal(pickAgenticPayLud16([], [{ id: "a", lud16: null }]), null);
    assert.equal(pickAgenticPayLud16([], []), null);
  });

  it("recognizes eXcalibur's pairing origin", () => {
    assert.equal(isExcaliburOrigin("excalibur-mcp"), true);
    assert.equal(isExcaliburOrigin("eXcalibur"), true);
    assert.equal(isExcaliburOrigin("taxsort-mcp"), false);
    assert.equal(isExcaliburOrigin(undefined), false);
  });
});
