- `upload_media` validates a JPEG, PNG, GIF, or WebP and uploads it to a
  public Blossom server (BUD-02 / kind 24242) signed by the patron's Nostr
  agent. The built-in fallback order is `cdn.nostrcheck.me`,
  `blossom.nostr.build`, `blossom.band`, then `blossom.primal.net`. No R2
  bucket, Pages route, or operator media credentials are required. Optional
  `BLOSSOM_SERVERS` overrides the list. The tool is a write fare (seed 5
  sats) and refunds on validation, a missing Nostr agent, every server
  failing, or a post the caller does not own.
- When `post_id` is set, `attach` is `nostr_image` (default), `inline_block1`,
  or `both`. `nostr_image` writes `doc.nostr.image` and NIP-92 `doc.nostr.imeta`;
  `inline_block1` prepends the bare HTTPS URL to Block 1 so Nostr clients
  render the image inline. Kind-1 publish emits the `imeta` tag when that
  metadata is present, and still writes the existing `r` image tag.
