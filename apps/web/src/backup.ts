// Backup and restore UI helpers (Slice C). Kept apart from main.ts
// so the error text and report lines stay unit-testable without
// booting the whole app.
//
// Scope, in the UI as on the server: this backup holds the IRIS
// database only. Mailbox content lives in Stalwart and needs its
// own backup. Nothing here may claim otherwise.

export type BackupStatus = {
  scope: string
  mailbox_data_included: boolean
  max_upload_bytes: number
  current_latest_migration: number | null
  pending_restore: {
    staged_at: string | null
    staged_by: string | null
    latest_migration: number | null
    backup_created_at: string | null
    pre_restore_backup: string | null
    restart_required: boolean
    writes_since_staged_will_be_lost: boolean
    warning: string
  } | null
}

export type RestoreReport = {
  ok: boolean
  scope: string
  mailbox_data_included: boolean
  backup_created_at: string
  backup_iris_version: string
  db_bytes: number
  db_sha256: string
  migrations: number[]
  latest_migration: number
  integrity: string
  foreign_key_violations: number
  counts: { users: number; mailboxes: number; domains: number | null }
  restart_required: boolean
  warnings: string[]
}

/** Typed by the owner to confirm a restore. Sent as a header so
 * the server can tell an explicit confirm from any other request. */
export const RESTORE_CONFIRM_WORD = 'RESTORE'

export const BACKUP_SCOPE_WARNING =
  'This backup holds the IRIS database only: people, roles, mailbox links, shared access, domains and audit history. ' +
  'It does not hold mailbox content. Messages live in Stalwart, so a full recovery also needs a Stalwart data backup. ' +
  'Treat the backup file like a password: it also holds queued outgoing mail in plaintext.'

/** Shown while a restore is staged. The staged database replaces
 * the live one at restart, so writes in between are discarded. */
export const PENDING_RESTORE_WARNING =
  'A restore is staged and applies on the next IRIS restart. ' +
  'Every change made in IRIS from the moment the restore was confirmed until that restart will be lost. ' +
  'Restart soon, or cancel the staged restore.'

/** Friendly text for the backup error codes the server answers. */
export function backupErrorText(code: string): string {
  return (
    {
      forbidden: 'Only the company owner can download a backup or restore one.',
      backup_unavailable:
        'Backup needs a file-backed database. This server is not configured for it.',
      backup_failed: 'The backup could not be written. Check disk space and try again.',
      backup_invalid_format:
        'That file is not an IRIS backup. Pick a .irisbak file downloaded from this page.',
      backup_checksum_mismatch:
        'The file does not match its checksum. It is damaged or was changed after download.',
      backup_manifest_mismatch:
        'The file manifest does not match the database inside it. Refusing to use it.',
      backup_not_sqlite: 'The database inside that file is not a SQLite database.',
      backup_integrity_failed:
        'The database inside that file failed its integrity check. Refusing to use it.',
      backup_schema_invalid:
        'That database is not an IRIS database, or it is missing required tables.',
      backup_foreign_object:
        'That database contains objects or schema changes IRIS never creates, such as a trigger or a view. Refusing to restore it.',
      backup_no_active_owner:
        'That backup has no active owner. Restoring it would lock everyone out of Admin, so it is refused.',
      backup_migration_too_new:
        'That backup was made by a newer IRIS version. Upgrade IRIS first, then restore.',
      backup_migration_unknown:
        'That backup records a migration this IRIS version does not know.',
      backup_migration_checksum_mismatch:
        'That backup records a migration whose contents differ from this IRIS version.',
      backup_too_large: 'That backup file is too large to upload here.',
      restore_confirm_required: `Type ${RESTORE_CONFIRM_WORD} to confirm the restore.`,
      restore_already_pending:
        'A restore is already staged. Cancel it below before staging another one.',
      restore_not_pending: 'No restore is staged right now.',
    }[code] ?? 'Something went wrong. Try again.'
  )
}

/** Lines for the dry-run report box. Plain facts from the server
 * report, with the scope warning kept in front. */
export function restoreReportLines(report: RestoreReport): string[] {
  const lines = [
    `Backup created ${report.backup_created_at} by IRIS ${report.backup_iris_version}.`,
    `Database size ${report.db_bytes} bytes, checksum verified, integrity ${report.integrity}.`,
    `Latest migration ${report.latest_migration}. People ${report.counts.users}, mailboxes ${report.counts.mailboxes}` +
      (report.counts.domains === null
        ? '.'
        : `, domains ${report.counts.domains}.`),
  ]
  if (report.foreign_key_violations > 0) {
    lines.push(
      `Warning: ${report.foreign_key_violations} foreign key violation(s) already exist in this backup. They will still exist after the restore.`,
    )
  }
  lines.push(...report.warnings)
  return lines
}
