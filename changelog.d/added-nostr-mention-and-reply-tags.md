- Kind-1 Nostr notes now `p`-tag every readable `nostr:npub1…` and
  `nostr:nprofile1…` mention so clients notify the mentioned pubkey.
  Malformed bech32 is left in the text and skipped. The same tagging runs
  when the scheduler publishes a stored template.
- `publish_nostr_post` accepts optional `reply_to` (`note1…`, `nevent1…`, or
  64-character hex). The parent is fetched from the nevent relay hints, then
  the agent's relays, then `wss://relay.tollbooth-dpyc.org`. The note carries
  NIP-10 marked `e` tags and the parent's `p` tags (deduped, excluding the
  agent's own pubkey). If the parent cannot be fetched the publish is refused
  rather than guessing the parent as the thread root.
