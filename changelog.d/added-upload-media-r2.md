- `upload_media` stores a JPEG, PNG, GIF, or WebP on Cloudflare R2 and returns
  a public URL at `https://excalibur.tollbooth-dpyc.com/media/<sha256>.<ext>`.
  Identical bytes reuse the same content-addressed object. The tool is a
  write fare (seed 5 sats) and refunds on validation, missing R2 credentials,
  storage failure, or a post the caller does not own.
- When `post_id` is set, `attach` is `nostr_image` (default), `inline_block1`,
  or `both`. `nostr_image` writes `doc.nostr.image` and NIP-92 `doc.nostr.imeta`;
  `inline_block1` prepends the bare HTTPS URL to Block 1 so Nostr clients
  render the image inline. Kind-1 publish emits the `imeta` tag when that
  metadata is present, and still writes the existing `r` image tag.
- Operator R2 credentials courier under `excalibur-operator` as
  `r2_account_id`, `r2_access_key_id`, `r2_secret_access_key`, and optional
  `r2_bucket_name` / `r2_public_base_url`. The same values may be set as
  `R2_*` environment variables. Template version 4 → 5; existing secrets
  stay vaulted, and the new fields can be delivered on their own.
