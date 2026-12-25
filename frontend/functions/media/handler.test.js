// Run with: node --test frontend/functions/media/handler.test.js

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { handleMediaRequest } from "./[[path]].js";

const SHA = "a".repeat(64);
const NAME = `${SHA}.png`;

function request(method, path) {
  return new Request(`https://excalibur.tollbooth-dpyc.com${path}`, { method });
}

function bucket(objects) {
  return {
    async get(key) {
      return objects[key] ?? null;
    },
  };
}

describe("media Pages Function", () => {
  it("rejects an invalid path with 400", async () => {
    const res = await handleMediaRequest(
      request("GET", "/media/not-a-hash.png"),
      { EXCALIBUR_MEDIA: bucket({}) },
      { path: "not-a-hash.png" },
    );
    assert.equal(res.status, 400);
  });

  it("returns 503 when the R2 binding is missing", async () => {
    const res = await handleMediaRequest(
      request("GET", `/media/${NAME}`),
      {},
      { path: NAME },
    );
    assert.equal(res.status, 503);
  });

  it("returns 404 when the object is missing", async () => {
    const res = await handleMediaRequest(
      request("GET", `/media/${NAME}`),
      { EXCALIBUR_MEDIA: bucket({}) },
      { path: [NAME] },
    );
    assert.equal(res.status, 404);
  });

  it("serves GET with content type, etag, cache, and CORS", async () => {
    const body = new Uint8Array([1, 2, 3]);
    const res = await handleMediaRequest(
      request("GET", `/media/${NAME}`),
      {
        EXCALIBUR_MEDIA: bucket({
          [`media/${NAME}`]: {
            body,
            httpEtag: '"abc"',
            httpMetadata: { contentType: "image/png" },
          },
        }),
      },
      { path: NAME },
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Content-Type"), "image/png");
    assert.equal(res.headers.get("ETag"), '"abc"');
    assert.equal(res.headers.get("Cache-Control"), "public, max-age=31536000, immutable");
    assert.equal(res.headers.get("Access-Control-Allow-Origin"), "*");
    assert.deepEqual(new Uint8Array(await res.arrayBuffer()), body);
  });

  it("serves HEAD without a body and falls back to the extension content type", async () => {
    const res = await handleMediaRequest(
      request("HEAD", `/media/${NAME}`),
      {
        EXCALIBUR_MEDIA: bucket({
          [`media/${NAME}`]: { body: new Uint8Array([9]), etag: "xyz" },
        }),
      },
      { path: NAME },
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Content-Type"), "image/png");
    assert.equal(res.headers.get("ETag"), '"xyz"');
    assert.equal((await res.arrayBuffer()).byteLength, 0);
  });
});
