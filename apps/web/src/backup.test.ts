import { describe, expect, it } from 'vitest'
import {
  BACKUP_SCOPE_WARNING,
  PENDING_RESTORE_WARNING,
  RESTORE_CONFIRM_WORD,
  backupErrorText,
  restoreReportLines,
  type RestoreReport,
} from './backup'

const report = (over: Partial<RestoreReport> = {}): RestoreReport => ({
  ok: true,
  scope: 'iris_database_only',
  mailbox_data_included: false,
  backup_created_at: '2026-12-16T00:00:00Z',
  backup_iris_version: '0.1.0',
  db_bytes: 12345,
  db_sha256: 'abc',
  migrations: [1, 2, 23],
  latest_migration: 23,
  integrity: 'ok',
  foreign_key_violations: 0,
  counts: { users: 3, mailboxes: 2, domains: 1 },
  restart_required: true,
  warnings: ['Mailbox content is not in this file.'],
  ...over,
})

describe('backup scope warning', () => {
  it('says mailbox content is not included', () => {
    expect(BACKUP_SCOPE_WARNING).toContain('does not hold mailbox content')
    expect(BACKUP_SCOPE_WARNING).toContain('Stalwart')
    expect(BACKUP_SCOPE_WARNING).not.toContain('—')
    expect(BACKUP_SCOPE_WARNING).toContain('queued outgoing mail in plaintext')
  })

  it('warns that writes after confirm are lost at restart', () => {
    expect(PENDING_RESTORE_WARNING).toContain('will be lost')
    expect(PENDING_RESTORE_WARNING).not.toContain('—')
  })
})

describe('backup error text', () => {
  it('maps the refusal codes to plain text', () => {
    expect(backupErrorText('backup_checksum_mismatch')).toContain('checksum')
    expect(backupErrorText('backup_migration_too_new')).toContain('newer IRIS')
    expect(backupErrorText('forbidden')).toContain('owner')
    expect(backupErrorText('restore_confirm_required')).toContain(
      RESTORE_CONFIRM_WORD,
    )
    expect(backupErrorText('backup_foreign_object')).toContain('trigger')
    expect(backupErrorText('backup_no_active_owner')).toContain(
      'no active owner',
    )
    expect(backupErrorText('nope')).toBe('Something went wrong. Try again.')
  })
})

describe('restore report lines', () => {
  it('shows counts, migration and server warnings', () => {
    const lines = restoreReportLines(report())
    expect(lines.join('\n')).toContain('Latest migration 23')
    expect(lines.join('\n')).toContain('People 3, mailboxes 2, domains 1')
    expect(lines).toContain('Mailbox content is not in this file.')
    expect(lines.join('\n')).not.toContain('foreign key')
  })

  it('warns when the backup already has foreign key violations', () => {
    const lines = restoreReportLines(report({ foreign_key_violations: 2 }))
    expect(lines.join('\n')).toContain('2 foreign key violation(s)')
  })
})
