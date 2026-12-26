import { describe, expect, it } from 'vitest'
import {
  AGENT_SCOPE_OPTIONS,
  agentEventLabel,
  agentKeyErrorText,
  agentKeyStatusLabel,
  agentScopeLabel,
  buildCreateAgentKeyPayload,
  mcpConfigExample,
  parseFolderAllowlist,
  type CreateAgentKeyInput,
} from './agent-access'

const input = (
  over: Partial<CreateAgentKeyInput> = {},
): CreateAgentKeyInput => ({
  name: 'Claude on my laptop',
  mailboxId: 'mb-1',
  scopes: ['mail:read', 'mail:search'],
  checkedFolders: [],
  extraAllowlistText: '',
  maxAgeDays: null,
  expiresDays: 90,
  dailyLimit: 1000,
  ratePerMinute: 60,
  ...over,
})

describe('scope options', () => {
  it('offers read, search, draft, organize and no send or delete', () => {
    expect(AGENT_SCOPE_OPTIONS.map((o) => o.value)).toEqual([
      'mail:read',
      'mail:search',
      'mail:draft',
      'mail:organize',
    ])
  })

  it('starts organize and draft off, read and search on', () => {
    const byValue = Object.fromEntries(
      AGENT_SCOPE_OPTIONS.map((o) => [o.value, o.defaultChecked]),
    )
    expect(byValue).toEqual({
      'mail:read': true,
      'mail:search': true,
      'mail:draft': false,
      'mail:organize': false,
    })
  })
})

describe('buildCreateAgentKeyPayload', () => {
  it('builds the backend body with all folders as null', () => {
    const { payload, error } = buildCreateAgentKeyPayload(input())
    expect(error).toBeNull()
    expect(payload).toEqual({
      name: 'Claude on my laptop',
      mailbox_id: 'mb-1',
      scopes: ['mail:read', 'mail:search'],
      folder_allowlist: null,
      max_age_days: null,
      expires_days: 90,
      daily_limit: 1000,
      rate_per_minute: 60,
    })
  })

  it('orders scopes for display and trims the name', () => {
    const { payload } = buildCreateAgentKeyPayload(
      input({
        name: '  Agent  ',
        scopes: ['mail:organize', 'mail:read'],
        checkedFolders: ['inbox'],
        extraAllowlistText: 'label:receipts',
        maxAgeDays: 30,
        expiresDays: 365,
      }),
    )
    expect(payload?.name).toBe('Agent')
    expect(payload?.scopes).toEqual(['mail:read', 'mail:organize'])
    expect(payload?.folder_allowlist).toEqual(['inbox', 'label:receipts'])
    expect(payload?.max_age_days).toBe(30)
    expect(payload?.expires_days).toBe(365)
  })

  it('rejects an empty name, no mailbox and no scopes', () => {
    expect(buildCreateAgentKeyPayload(input({ name: ' ' })).error).toContain(
      'name',
    )
    expect(
      buildCreateAgentKeyPayload(input({ mailboxId: '' })).error,
    ).toContain('mailbox')
    expect(buildCreateAgentKeyPayload(input({ scopes: [] })).error).toContain(
      'at least one',
    )
    expect(
      buildCreateAgentKeyPayload(input({ scopes: ['mail:send'] })).error,
    ).toContain('at least one')
  })

  it('rejects expiry, age and limits outside the backend ranges', () => {
    expect(
      buildCreateAgentKeyPayload(input({ expiresDays: 31 })).error,
    ).toContain('30, 90 or 365')
    expect(
      buildCreateAgentKeyPayload(input({ maxAgeDays: 7 })).error,
    ).toContain('Mail age')
    expect(
      buildCreateAgentKeyPayload(input({ dailyLimit: 0 })).error,
    ).toContain('daily limit')
    expect(
      buildCreateAgentKeyPayload(input({ dailyLimit: 1.5 })).error,
    ).toContain('daily limit')
    expect(
      buildCreateAgentKeyPayload(input({ ratePerMinute: 601 })).error,
    ).toContain('per-minute')
  })
})

describe('parseFolderAllowlist', () => {
  it('nothing picked means all folders', () => {
    expect(parseFolderAllowlist([], '')).toEqual({
      entries: null,
      error: null,
    })
    expect(parseFolderAllowlist([], ' , ')).toEqual({
      entries: null,
      error: null,
    })
  })

  it('merges checked folders and typed labels, deduped', () => {
    expect(
      parseFolderAllowlist(['inbox', 'archive'], 'label:receipts, inbox'),
    ).toEqual({
      entries: ['inbox', 'archive', 'label:receipts'],
      error: null,
    })
  })

  it('rejects a label the server would reject', () => {
    expect(parseFolderAllowlist([], 'label:Bad Label').error).toContain(
      'not a valid label',
    )
    expect(parseFolderAllowlist([], 'label:').error).toContain(
      'not a valid label',
    )
  })

  it('rejects entries with spaces or slashes', () => {
    expect(parseFolderAllowlist([], 'my folder').error).toContain(
      'not a folder or label',
    )
    expect(parseFolderAllowlist(['nope'], '').error).toContain('Unknown folder')
  })
})

describe('mcpConfigExample', () => {
  it('shows iris-mcp and the env name, never a real key', () => {
    const example = mcpConfigExample()
    const parsed = JSON.parse(example)
    expect(parsed.mcpServers.iris.command).toBe('iris-mcp')
    expect(Object.keys(parsed.mcpServers.iris.env)).toEqual(['IRIS_AGENT_KEY'])
    expect(example).not.toContain('iris_agent_')
  })

  it('adds the base URL only when given', () => {
    const parsed = JSON.parse(mcpConfigExample('https://mail.example.com'))
    expect(parsed.mcpServers.iris.env.IRIS_BASE_URL).toBe(
      'https://mail.example.com',
    )
    expect(mcpConfigExample('https://mail.example.com')).not.toContain(
      'iris_agent_',
    )
  })
})

describe('labels and error text', () => {
  it('labels scopes, statuses and events in plain words', () => {
    expect(agentScopeLabel('mail:organize')).toBe('Organize')
    expect(agentScopeLabel('mail:other')).toBe('mail:other')
    expect(agentKeyStatusLabel('grace')).toContain('Grace')
    expect(agentKeyStatusLabel('expired')).toBe('Expired')
    expect(agentEventLabel('call')).toBe('Agent call')
    expect(agentEventLabel('created')).toBe('Key created')
  })

  it('maps the backend error codes', () => {
    expect(agentKeyErrorText('mailbox_locked')).toContain('locked')
    expect(agentKeyErrorText('key_not_active')).toContain('no longer active')
    expect(agentKeyErrorText('invalid_folder_allowlist')).toContain('label:')
    expect(agentKeyErrorText('too_many_agent_keys')).toContain('20 live')
    expect(agentKeyErrorText('nope')).toBe('Something went wrong. Try again.')
  })
})
