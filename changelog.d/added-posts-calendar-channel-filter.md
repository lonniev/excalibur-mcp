- Posts and Calendar can filter by one or more channels (X, Nostr, or
  both). None selected shows every post. A post matches when it is destined
  for or was sent on a selected channel: drafts and scheduled posts use
  `doc.channels` (absent means X-only), and sent posts also count delivery
  evidence (`tweet_url` for X, a Nostr event id or naddr for Nostr).
