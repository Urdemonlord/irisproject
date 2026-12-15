// Session-role refresh for the cached account. Kept apart from
// main.ts so the mailbox-preservation rule stays unit-testable.

export type SessionInfo = { email: string; role?: string; is_admin?: boolean }

/** Fold a fresh session response into the cached account. Role and
 * admin flag come from the server, so a promotion or demotion by
 * another owner shows up without a relogin. The selected mailbox
 * (`mb`) and the mailbox list (`boxes`) are local state and are
 * preserved: refreshing the role must not bounce the user back to
 * their primary mailbox. */
export function applySession<A extends { email: string; role: string; is_admin: boolean }>(
  account: A,
  session: SessionInfo,
): A {
  return {
    ...account,
    email: session.email,
    role: session.role ?? (session.is_admin ? 'admin' : 'member'),
    is_admin: session.is_admin === true,
  }
}
