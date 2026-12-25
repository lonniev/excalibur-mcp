- The Posts Manager editor no longer re-applies the saved post on every
  change. Since the multi-channel chips (#779), the dirty-check signature
  depended on the live channel selection, so the load effect re-ran and reset
  the editor in a loop; the channel chips and other widgets appeared not to
  react.
