- Domain tables are reached through the SDK's shared `NeonPersistence` instead
  of a local copy of the same code. A second request arriving while the service
  starts now waits for the tables to be created; before, it could query a
  missing table and then work on retry.
