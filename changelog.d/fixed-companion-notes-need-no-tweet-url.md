- A companion Nostr note no longer waits on X. Only a note that references
  `{{tweet_url}}` needs the tweet's URL. When X returns no URL, that note is
  skipped and reported as `tweet_url_unavailable`, and every other note still
  publishes.
