-- Research-only wallet high-water floor. Provision externally exactly once.
-- Never use a peer request to create, delete, or reset a row.
CREATE TABLE IF NOT EXISTS zephyr_v3_compact_wallet_floor (
  identity TEXT PRIMARY KEY NOT NULL CHECK(length(identity)=64 AND identity NOT GLOB '*[^0-9a-f]*'),
  record_hex TEXT NOT NULL CHECK(length(record_hex)=296 AND record_hex NOT GLOB '*[^0-9a-f]*'),
  revision INTEGER NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
  height INTEGER NOT NULL CHECK(height BETWEEN 1 AND 9007199254740991),
  digest TEXT NOT NULL CHECK(length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*')
) STRICT;
