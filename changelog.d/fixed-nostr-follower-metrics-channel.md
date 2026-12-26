- `post_performance` scopes follower count, following count, follower history,
  and 30-day growth by channel. A Nostr view reports the Nostr agent's own
  kind-3 graph and never echoes the patron's X follower history. X and
  all-channel views keep the existing X series.
- Daily follower snapshots are stored per `(npub, channel, day)`. Existing
  rows are backfilled as `channel = 'x'` and the primary key is widened so X
  and Nostr readings on the same day coexist. No live rows are deleted.
- Harvest ticks and Nostr performance lookups write the agent's follower and
  following counts from relays, paging kind-3 reads and treating a timeout as
  a missed day rather than a failed sweep.
