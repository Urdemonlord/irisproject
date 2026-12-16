-- Invite/reset accept recovery state (Slice 2 review fix).
--
-- Accept claims the token, writes the password to Stalwart, then
-- finishes the IRIS side (activation, session revoke, audit) in a
-- second transaction. If that transaction fails, the password has
-- already changed and the token is consumed. These columns record
-- how far accept got so the same link can finish the IRIS side on
-- retry without writing another password: `password_written_at`
-- after the Stalwart write succeeds, `completed_at` when the IRIS
-- transaction commits. A completed link is dead again, exactly as
-- a used token was before.
ALTER TABLE account_invites ADD COLUMN password_written_at TEXT;
ALTER TABLE account_invites ADD COLUMN completed_at TEXT;
