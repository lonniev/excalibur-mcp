- Nostr is a channel of its own. `provision_nostr_agent` mints a labeled bot
  identity per patron: one keypair, sealed at rest with the wheel's
  `VaultCipher` and never returned. It publishes a kind-0 profile (NIP-24
  `bot: true`, optional NIP-05) and a NIP-65 relay list with
  `wss://relay.tollbooth-dpyc.org` first, and returns the agent's npub and hex
  pubkey for the relay allowlist. `get_nostr_agent` reads it back for free.
- `publish_nostr_post` publishes, signed by that agent, either a kind-1 note
  or a NIP-23 kind-30023 article followed by a kind-1 teaser that embeds it
  through `nostr:naddr1…` and an `a` tag. It needs nothing from X and returns
  `nevent`, `naddr`, each relay's answer, and the allowlist fix when the
  first-party relay refuses.
- Stored posts take `doc.channels` (`{"x", "nostr"}`) and `doc.nostr` (kind,
  title, summary, teaser, hashtags, image, canonical URL, `d`). The scheduler
  publishes a Nostr-only post without touching X, under the same billing,
  hold, and fenced send-mark rules as a tweet. A post on both channels goes to X
  first, then Nostr. Where each post reached Nostr is stored on its row
  (`nostr_event_id`, `nostr_naddr`, `nostr_published_at`, `nostr_relays`).
  A doc without `channels` stays X-only.
