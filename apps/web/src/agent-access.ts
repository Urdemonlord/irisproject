// Agent access UI helpers (Organize > Agent access). Kept apart
// from main.ts so the payload building, the MCP config example and
// the error text stay unit-testable without booting the whole app.
//
// The server is the authority (apps/api/src/agent.rs): an agent
// key reads one personal mailbox with the scopes picked here.
// There is no send scope and no delete scope, because the agent
// API has no send or delete route at all.

/** One agent key as GET /api/v1/agent-keys returns it. The token
 * itself is never in this shape; only its last 4 characters. */
export type AgentKey = {
  key_id: string
  name: string
  mailbox_id: string
  mailbox_email: string
  last4: string
  scopes: string[]
  folder_allowlist: string[] | null
  max_age_days: number | null
  expires_at: string
  status: string
  created_at: string
  last_used_at: string | null
  last_used_ip: string | null
  daily_limit: number
  rate_per_minute: number
  rotated_from: string | null
  grace_until: string | null
}

/** One row of GET /api/v1/agent-keys/:key_id/log. Metadata only:
 * the log holds no message content, and the UI shows none. */
export type AgentKeyEvent = {
  id: string
  event: string
  endpoint: string | null
  scope: string | null
  result_count: number | null
  status: string
  created_at: string
}

export type AgentScopeOption = {
  value: string
  label: string
  hint: string
  defaultChecked: boolean
}

/** The four scopes the server accepts, in display order. Read and
 * Search start checked; Draft and Organize change the mailbox, so
 * they start off and the owner opts in. */
export const AGENT_SCOPE_OPTIONS: AgentScopeOption[] = [
  {
    value: 'mail:read',
    label: 'Read',
    hint: 'Open messages and read them.',
    defaultChecked: true,
  },
  {
    value: 'mail:search',
    label: 'Search',
    hint: 'Search messages and list folders.',
    defaultChecked: true,
  },
  {
    value: 'mail:draft',
    label: 'Draft',
    hint: 'Create and edit drafts. A draft is never sent by the agent.',
    defaultChecked: false,
  },
  {
    value: 'mail:organize',
    label: 'Organize',
    hint: 'Mark read or unread, star, add labels and move messages.',
    defaultChecked: false,
  },
]

/** Folder roles offered as checkboxes. None checked means every
 * folder. Trash is not offered: an agent has no business there,
 * and the server only accepts it as a typed entry. */
export const AGENT_FOLDER_OPTIONS: { value: string; label: string }[] = [
  { value: 'inbox', label: 'Inbox' },
  { value: 'sent', label: 'Sent' },
  { value: 'drafts', label: 'Drafts' },
  { value: 'archive', label: 'Archive' },
]

const FOLDER_ROLES = ['inbox', 'sent', 'drafts', 'archive', 'trash']
// Same label shape the server checks (valid_label in crates/mail).
const LABEL_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/
// A custom folder id shape (valid_message_id on the server).
const FOLDER_ID_RE = /^[A-Za-z0-9_-]{1,128}$/

export type AllowlistResult =
  { entries: string[] | null; error: null } | { entries: null; error: string }

/** Build the folder allowlist from the checked folders plus the
 * free-text entries (comma separated `label:<name>` or a folder
 * id). Nothing picked at all means null: every folder. Anything
 * picked means the agent sees only mail in those folders or with
 * those labels. Duplicates collapse. */
export function parseFolderAllowlist(
  checkedFolders: string[],
  extraText: string,
): AllowlistResult {
  const entries: string[] = []
  const push = (entry: string) => {
    if (!entries.includes(entry)) entries.push(entry)
  }
  for (const folder of checkedFolders) {
    if (!FOLDER_ROLES.includes(folder))
      return { entries: null, error: `Unknown folder "${folder}".` }
    push(folder)
  }
  for (const raw of extraText.split(',')) {
    const entry = raw.trim()
    if (!entry) continue
    if (entry.startsWith('label:')) {
      if (!LABEL_RE.test(entry.slice('label:'.length)))
        return {
          entries: null,
          error: `"${entry}" is not a valid label. Use label:<name> with 1 to 32 lowercase letters, numbers, "-" or "_".`,
        }
    } else if (!FOLDER_ROLES.includes(entry) && !FOLDER_ID_RE.test(entry)) {
      return {
        entries: null,
        error: `"${entry}" is not a folder or label. Use a folder name, a folder id, or label:<name>.`,
      }
    }
    push(entry)
  }
  if (entries.length > 32)
    return {
      entries: null,
      error: 'Pick at most 32 folders and labels.',
    }
  return { entries: entries.length ? entries : null, error: null }
}

export type CreateAgentKeyInput = {
  name: string
  mailboxId: string
  scopes: string[]
  checkedFolders: string[]
  extraAllowlistText: string
  maxAgeDays: number | null
  expiresDays: number
  dailyLimit: number
  ratePerMinute: number
}

export type CreateAgentKeyPayload = {
  name: string
  mailbox_id: string
  scopes: string[]
  folder_allowlist: string[] | null
  max_age_days: number | null
  expires_days: number
  daily_limit: number
  rate_per_minute: number
}

export type PayloadResult =
  | { payload: CreateAgentKeyPayload; error: null }
  | { payload: null; error: string }

/** Validate the create form and build the POST body. The checks
 * mirror the server so the owner gets a plain message here
 * instead of an error code after the round trip. Scopes come out
 * in display order, whatever order they were ticked in. */
export function buildCreateAgentKeyPayload(
  input: CreateAgentKeyInput,
): PayloadResult {
  const name = input.name.trim()
  if (!name || [...name].length > 64)
    return {
      payload: null,
      error: 'Give the key a name of 1 to 64 characters.',
    }
  if (!input.mailboxId)
    return {
      payload: null,
      error: 'Pick an unlocked personal mailbox for this key.',
    }
  const known = AGENT_SCOPE_OPTIONS.map((o) => o.value)
  const scopes = known.filter((s) => input.scopes.includes(s))
  if (!scopes.length || scopes.length !== new Set(input.scopes).size)
    return {
      payload: null,
      error: 'Pick at least one thing the agent may do.',
    }
  if (![30, 90, 365].includes(input.expiresDays))
    return {
      payload: null,
      error: 'The key must expire in 30, 90 or 365 days.',
    }
  if (input.maxAgeDays !== null && ![30, 90, 365].includes(input.maxAgeDays))
    return {
      payload: null,
      error: 'Mail age must be no limit, or 30, 90 or 365 days.',
    }
  if (
    !Number.isInteger(input.dailyLimit) ||
    input.dailyLimit < 1 ||
    input.dailyLimit > 100000
  )
    return {
      payload: null,
      error: 'The daily limit must be a whole number from 1 to 100000.',
    }
  if (
    !Number.isInteger(input.ratePerMinute) ||
    input.ratePerMinute < 1 ||
    input.ratePerMinute > 600
  )
    return {
      payload: null,
      error: 'The per-minute limit must be a whole number from 1 to 600.',
    }
  const allowlist = parseFolderAllowlist(
    input.checkedFolders,
    input.extraAllowlistText,
  )
  if (allowlist.error) return { payload: null, error: allowlist.error }
  return {
    payload: {
      name,
      mailbox_id: input.mailboxId,
      scopes,
      folder_allowlist: allowlist.entries,
      max_age_days: input.maxAgeDays,
      expires_days: input.expiresDays,
      daily_limit: input.dailyLimit,
      rate_per_minute: input.ratePerMinute,
    },
    error: null,
  }
}

/** MCP client config example for iris-mcp. The key itself is
 * never in here, only the IRIS_AGENT_KEY environment variable
 * name with a placeholder value, so copying this example into a
 * config file or a repo leaks nothing. */
export function mcpConfigExample(baseUrl?: string): string {
  const env: Record<string, string> = {
    IRIS_AGENT_KEY: '<paste your agent key here>',
  }
  if (baseUrl) env.IRIS_BASE_URL = baseUrl
  return JSON.stringify(
    {
      mcpServers: {
        iris: {
          command: 'iris-mcp',
          env,
        },
      },
    },
    null,
    2,
  )
}

/** Short label for a scope value, for the key list. */
export function agentScopeLabel(scope: string): string {
  return AGENT_SCOPE_OPTIONS.find((o) => o.value === scope)?.label ?? scope
}

/** Short label for a key status. Grace is a rotated old key in
 * its 24 hour overlap window. */
export function agentKeyStatusLabel(status: string): string {
  switch (status) {
    case 'active':
      return 'Active'
    case 'grace':
      return 'Grace (old key)'
    case 'revoked':
      return 'Revoked'
    case 'expired':
      return 'Expired'
    default:
      return status
  }
}

/** Short label for a log event. */
export function agentEventLabel(event: string): string {
  switch (event) {
    case 'created':
      return 'Key created'
    case 'rotated':
      return 'Key rotated'
    case 'revoked':
      return 'Key revoked'
    case 'call':
      return 'Agent call'
    default:
      return event
  }
}

/** Friendly text for the error codes the agent-key endpoints
 * answer. */
export function agentKeyErrorText(code: string): string {
  return (
    (
      {
        invalid_name: 'Give the key a name of 1 to 64 characters.',
        invalid_scopes: 'Pick at least one thing the agent may do.',
        invalid_expiry: 'The key must expire in 30, 90 or 365 days.',
        invalid_folder_allowlist:
          'A folder or label entry is not valid. Use a folder name, a folder id, or label:<name> with lowercase letters.',
        invalid_max_age: 'Mail age must be no limit, or 30, 90 or 365 days.',
        invalid_limits:
          'The daily limit must be 1 to 100000 and the per-minute limit 1 to 600.',
        mailbox_locked:
          'That mailbox is locked in this session. Unlock it first (mailbox switcher, top of the mail view), then try again.',
        too_many_agent_keys:
          'You already have 20 live agent keys. Revoke one before creating another.',
        key_not_active:
          'That key is no longer active. Reload the page to see its current state.',
        not_found:
          'That mailbox or key was not found for your account. Shared mailboxes cannot have agent keys yet.',
        network: 'Can’t reach IRIS. Check your connection and try again.',
      } as Record<string, string>
    )[code] ?? 'Something went wrong. Try again.'
  )
}
