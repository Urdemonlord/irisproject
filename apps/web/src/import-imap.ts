// IMAP import UI helpers (Slice B). Kept apart from main.ts so
// the preset, progress math and error text stay unit-testable
// without booting the whole app.

export type ImportFolder = {
  source_name: string
  target_name: string
  status: string
  total: number
  imported: number
  skipped: number
  failed: number
  error_code: string | null
}

export type ImportJob = {
  id: string
  mailbox_id: string
  host: string
  port: number
  tls: string
  username: string
  status: string
  cancel_requested: boolean
  limit_reached: boolean
  total_messages: number
  imported: number
  skipped_duplicates: number
  skipped_too_large: number
  failed_messages: number
  bytes_imported: number
  error_code: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
  folders: ImportFolder[]
}

/** Gmail IMAP settings. The password is an app password, never
 * the Google account password. */
export const GMAIL_PRESET = {
  host: 'imap.gmail.com',
  port: 993,
  tls: 'implicit',
} as const

/** A job still moving: the UI polls while any job is active. */
export function importJobActive(job: ImportJob): boolean {
  return job.status === 'queued' || job.status === 'running'
}

/** Messages the job has decided on so far. */
export function importExamined(job: ImportJob): number {
  return (
    job.imported +
    job.skipped_duplicates +
    job.skipped_too_large +
    job.failed_messages
  )
}

/** Progress 0 to 100 for the bar. A finished job reads 100 even
 * when it stopped early (cancel, limit, failure); the status
 * line next to the bar says why. An active job with no total
 * yet reads 0. */
export function importProgressPercent(job: ImportJob): number {
  if (!importJobActive(job)) return 100
  if (job.total_messages <= 0) return 0
  return Math.min(100, Math.round((importExamined(job) / job.total_messages) * 100))
}

/** One-line status for a job, honest about partial results. */
export function importStatusLine(job: ImportJob): string {
  const counts =
    `${job.imported} imported, ${job.skipped_duplicates} duplicates skipped, ` +
    `${job.skipped_too_large} too large, ${job.failed_messages} failed`
  switch (job.status) {
    case 'queued':
      return 'Waiting to start.'
    case 'running':
      return job.cancel_requested
        ? `Cancelling after the current message. ${counts}.`
        : `Importing. ${counts} of ${job.total_messages}.`
    case 'completed':
      return job.limit_reached
        ? `Stopped at the import limit. ${counts}. Run import again to continue; copied mail is skipped.`
        : `Done. ${counts}.`
    case 'cancelled':
      return `Cancelled. ${counts}. Run import again to continue; copied mail is skipped.`
    case 'interrupted':
      return `Interrupted by a server restart. ${counts}. Run import again to continue; copied mail is skipped.`
    case 'failed':
      return `Failed. ${counts}. ${importErrorText(job.error_code)}`
    default:
      return counts
  }
}

/** Human text for the fixed error codes the API returns. Server
 * response text never reaches the client, so every code maps
 * here. */
export function importErrorText(code: string | null | undefined): string {
  switch (code) {
    case 'import_host_blocked':
      return 'That host is not allowed. Import only connects to public IMAP servers.'
    case 'import_host_unreachable':
      return 'That host could not be found. Check the server name.'
    case 'import_invalid_port':
      return 'Port must be 993 with SSL/TLS or 143 with STARTTLS.'
    case 'import_invalid_tls':
      return 'Choose SSL/TLS or STARTTLS.'
    case 'import_invalid_username':
      return 'Enter the username for the source mailbox.'
    case 'import_invalid_password':
      return 'Enter the app password for the source mailbox.'
    case 'import_auth_failed':
      return 'Sign-in was refused. Check the username and app password. For Gmail, the password must be an app password, not your Google password.'
    case 'import_unreachable':
      return 'The source server could not be reached, or the connection dropped. Run import again to continue.'
    case 'import_protocol_error':
      return 'The source server answered in a way IRIS could not read. Run import again to continue.'
    case 'import_message_too_large':
      return 'A message was larger than the import limit and the connection had to stop. Run import again to continue.'
    case 'import_over_quota':
      return 'This mailbox is over its storage quota. Free space, then run import again.'
    case 'import_mail_server_error':
      return 'The IRIS mail server could not store imported mail. Try again shortly.'
    case 'import_shared_not_supported':
      return 'Import goes to your own mailbox only, not a shared mailbox. Open your personal mailbox and try there.'
    case 'import_already_running':
      return 'An import is already running for your account. Wait for it, or cancel it first.'
    case 'import_busy':
      return 'Other imports are running right now. Try again in a few minutes.'
    case 'import_too_many_starts':
      return 'Too many imports started in the last hour. Try again later.'
    case 'import_not_running':
      return 'That import is no longer running.'
    case 'import_folder_failed':
      return 'This folder could not be opened or created.'
    case 'import_interrupted':
      return 'Interrupted by a server restart. Run import again to continue.'
    case 'mailbox_locked':
      return 'Unlock this mailbox first, then start the import.'
    default:
      return 'Something went wrong. Try again.'
  }
}
