- Sent Nostr posts that never received harvest jobs (notes published before
  Nostr harvesting shipped, and ad-hoc `publish_nostr_post` sends) are now
  recorded and scheduled. The harvest tick backfills a bounded batch of those
  rows, reuses the original send time so past +15m/+1h offsets are due at
  once, and still runs an immediate harvest when the send time is missing.
- `get_nostr_agent` reports the published relay list (first-party, extras,
  and the DPYC registry). The connect panel still edits only the stored extras.
- Nostr harvest reads zap-provider relays `wss://yabu.me` and
  `wss://nostr.data.haus`, and each snapshot records which relays were queried,
  which answered, and which missed.
