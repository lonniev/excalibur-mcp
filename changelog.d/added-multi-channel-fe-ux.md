- The web app gets a dedicated **Channels** page: one card per channel
  (Nostr first, then X) with its live status and connected identity, a
  default-on-new-posts switch, and inline setup. Nostr setup is per patron —
  provision or update your own Nostr agent (display name, about, optional
  NIP-05 and relays), copy its npub and hex pubkey, or rotate its key after a
  confirm. X keeps its existing OAuth flow inside its card. Profile now shows
  only a one-line Channels summary with a link.
- The composer gets channel chips beside the post actions. A new post starts
  from the patron's saved default, else Nostr when the agent is provisioned —
  never X by default unless X is the only connected channel. Turning Nostr on
  offers a compact format strip (note or article, title, hashtags, teaser).
  **Post It** publishes to every chosen channel (`publish_nostr_post` for
  Nostr, `post_tweet` for X) and shows a result pill per channel; a
  Nostr-only post never calls X. Save and Schedule store `doc.channels` and
  `doc.nostr`.
- The per-block Nostr companion-note toggle is retired. Older posts that
  already carry a companion-note block still open, marked "Legacy".
