import { describe, expect, it } from 'vitest'
import {
  GMAIL_PRESET,
  importErrorText,
  importExamined,
  importJobActive,
  importProgressPercent,
  importStatusLine,
  type ImportJob,
} from './import-imap'

const job = (over: Partial<ImportJob> = {}): ImportJob => ({
  id: 'job-1',
  mailbox_id: 'mb1',
  host: 'imap.gmail.com',
  port: 993,
  tls: 'implicit',
  username: 'me@gmail.example',
  status: 'running',
  cancel_requested: false,
  limit_reached: false,
  total_messages: 10,
  imported: 3,
  skipped_duplicates: 1,
  skipped_too_large: 1,
  failed_messages: 0,
  bytes_imported: 1234,
  error_code: null,
  created_at: '2026-12-16T00:00:00Z',
  started_at: null,
  finished_at: null,
  folders: [],
  ...over,
})

describe('gmail preset', () => {
  it('is imap.gmail.com on 993 with implicit TLS', () => {
    expect(GMAIL_PRESET).toEqual({
      host: 'imap.gmail.com',
      port: 993,
      tls: 'implicit',
    })
  })
})

describe('import progress', () => {
  it('counts every decided message', () => {
    expect(importExamined(job())).toBe(5)
    expect(importProgressPercent(job())).toBe(50)
  })

  it('reads 0 before the total is known and 100 when finished', () => {
    expect(importProgressPercent(job({ total_messages: 0 }))).toBe(0)
    expect(importProgressPercent(job({ status: 'cancelled' }))).toBe(100)
    expect(importJobActive(job())).toBe(true)
    expect(importJobActive(job({ status: 'completed' }))).toBe(false)
  })
})

describe('import status line', () => {
  it('says a limit stop can continue by running again', () => {
    const line = importStatusLine(
      job({ status: 'completed', limit_reached: true }),
    )
    expect(line).toContain('Stopped at the import limit')
    expect(line).toContain('Run import again to continue')
  })

  it('names the auth failure honestly', () => {
    const line = importStatusLine(
      job({ status: 'failed', error_code: 'import_auth_failed' }),
    )
    expect(line).toContain('app password')
  })

  it('never uses an em dash', () => {
    for (const status of [
      'queued',
      'running',
      'completed',
      'cancelled',
      'interrupted',
      'failed',
    ]) {
      expect(importStatusLine(job({ status }))).not.toContain('—')
    }
    expect(importErrorText('import_host_blocked')).not.toContain('—')
  })
})
