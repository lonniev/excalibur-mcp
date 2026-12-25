// Cloudflare Pages Function: public GET/HEAD for /media/<sha256>.<ext>
// Objects live in the EXCALIBUR_MEDIA R2 bucket at the same key.

const MEDIA_KEY = /^[0-9a-f]{64}\.(jpg|png|gif|webp)$/;

const EXT_CONTENT_TYPE = {
  jpg: "image/jpeg",
  png: "image/png",
  gif: "image/gif",
  webp: "image/webp",
};

function mediaName(params, request) {
  const raw = params && params.path;
  if (Array.isArray(raw)) return raw.join("/");
  if (typeof raw === "string" && raw) return raw;
  try {
    const pathname = new URL(request.url).pathname;
    const prefix = "/media/";
    if (pathname.startsWith(prefix)) return pathname.slice(prefix.length);
  } catch {
    // fall through
  }
  return "";
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Cache-Control": "public, max-age=31536000, immutable",
  };
}

function jsonError(status, message) {
  return new Response(JSON.stringify({ error: message }), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
    },
  });
}

export async function handleMediaRequest(request, env, params) {
  const method = (request.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD") {
    return jsonError(405, "method not allowed");
  }

  const name = mediaName(params, request);
  if (!MEDIA_KEY.test(name)) {
    return jsonError(400, "invalid media path");
  }

  const bucket = env && env.EXCALIBUR_MEDIA;
  if (!bucket || typeof bucket.get !== "function") {
    return jsonError(503, "media store is not configured");
  }

  const key = `media/${name}`;
  let object;
  try {
    object = await bucket.get(key);
  } catch {
    return jsonError(503, "media store is unavailable");
  }
  if (!object) {
    return jsonError(404, "media not found");
  }

  const ext = name.slice(name.lastIndexOf(".") + 1);
  const contentType =
    (object.httpMetadata && object.httpMetadata.contentType) ||
    EXT_CONTENT_TYPE[ext] ||
    "application/octet-stream";
  const headers = new Headers(corsHeaders());
  headers.set("Content-Type", contentType);
  const etag = object.httpEtag || (object.etag ? `"${object.etag}"` : "");
  if (etag) headers.set("ETag", etag);

  if (method === "HEAD") {
    return new Response(null, { status: 200, headers });
  }
  return new Response(object.body, { status: 200, headers });
}

export async function onRequest(context) {
  return handleMediaRequest(context.request, context.env, context.params);
}
