// Session-role refresh for the cached account. Kept apart from
// main.ts so the mailbox-preservation rule stays unit-testable.

export type SessionInfo = { email: string; role?: string; is_admin?: boolean }

/** Fold a fresh session response into the cached account. Role and
 * admin flag come from the server, so a promotion or demotion by
 * another owner shows up without a relogin. The selected mailbox
 * (`mb`) and the mailbox list (`boxes`) are local state and are
 * preserved: refreshing the role must not bounce the user back to
 * their primary mailbox. */
export function applySession<
  A extends { email: string; lifetime: number; role: string; is_admin: boolean },
>(account: A, session: SessionInfo): A {
  return {
    ...account,
    email: session.email,
    role: session.role ?? (session.is_admin ? 'admin' : 'member'),
    is_admin: session.is_admin === true,
  }
}

/** Apply a session response only if the account lifetime that
 * requested it is still signed in. Logout and 401 handlers clear
 * the cached account while the request is in flight; applying the
 * late response then would resurrect a signed-out account with no
 * mailbox state. A different account signing in meanwhile is also
 * left untouched. The same account signing in again is a new
 * lifetime and is also left untouched: email alone cannot tell
 * the two apart. Within the same lifetime the response is folded
 * into the current account object, so a mailbox switch made while
 * the request was in flight is preserved. Returns the account to
 * keep: the updated one, or `current` unchanged when discarded. */
export function applySessionIfCurrent<
  A extends { email: string; lifetime: number; role: string; is_admin: boolean },
>(captured: A, current: A | null, session: SessionInfo): A | null {
  if (!current || current.lifetime !== captured.lifetime || current.email !== captured.email) return current
  return applySession(current, session)
}
