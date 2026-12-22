-- Compose send idempotency (PR #107 review): the web offline
-- queue retries a send whose response was lost; without a key
-- the retry queues a second copy. The client generates one
-- Idempotency-Key per send attempt and resends it on replay.
-- Keys live 7 days, matching the client queue expiry, then are
-- pruned opportunistically on the next keyed send.
CREATE TABLE compose_send_keys (
    user_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    pending_id TEXT NOT NULL,
    send_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (user_id, idempotency_key)
);
