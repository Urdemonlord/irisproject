//! DMARC dashboard: aggregate DMARC reports across domains.
//!
//! Reports arrive as mail: a receiving server sends one aggregate XML
//! report per domain per day as an attachment (`.xml`, `.xml.gz`, or
//! `.zip`). The dashboard does not watch for them in the background; the
//! user scans the inbox on demand and the parsed reports are stored in
//! SQLite, so the dashboard is instant afterwards and a re-scan never
//! imports the same report twice.
//!
//! Storage is per user *and* per mailbox (`user_id`, `mailbox_id`): a
//! report imported from one mailbox is invisible from another, and from
//! another user. The scan only ever uses the signed-in user's own JMAP
//! credentials, like every other mailbox read.
use crate::{
    check_read_limit, mailbox_creds, owned_account, owned_account_write, sanitized_filename,
    ApiError, ApiResult, AppState, Creds, CurrentUser, S,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Extension, Json,
};
use iris_config::limits::{
    MAX_DMARC_RECORDS_PER_REPORT, MAX_DMARC_REPORTS_PER_USER, MAX_DMARC_SCAN_ATTACHMENT_BYTES,
    MAX_DMARC_SCAN_MESSAGES,
};
use iris_database::dmarc as dmarc_db;
use iris_mail::{
    dmarc::{dmarc_passed, parse_aggregate_report, DmarcReport},
    extract_text_attachment, MessageSummary,
};
use serde::Serialize;
use serde_json::json;
use std::collections::HashSet;

/// A report-shaped attachment: the same name / type test the preview
/// extractor applies, checked *before* downloading so a scan never
/// downloads a 5 MB invoice PDF just to learn it is not a report.
fn looks_like_report(name: &str, content_type: &str) -> bool {
    let lower_name = name.to_lowercase();
    let lower_type = content_type.to_lowercase();
    lower_name.ends_with(".xml")
        || lower_name.ends_with(".gz")
        || lower_name.ends_with(".zip")
        || lower_type.contains("xml")
        || lower_type.contains("gzip")
        || lower_type.contains("x-gzip")
        || lower_type.contains("zip")
}

/// Stores one parsed report and its per-source rows. Returns `true` when
/// the report is new, `false` when it was already imported (same message
/// or same report id / domain / window) or the user's report cap is hit.
/// Totals count every record in the report; only the stored rows are
/// capped, so the totals stay right while the drill-down stays bounded.
async fn store_report(
    pool: &sqlx::SqlitePool,
    user_id: &str,
    mailbox_id: &str,
    message_id: &str,
    report: &DmarcReport,
) -> Result<bool, sqlx::Error> {
    let total: i64 = report.records.iter().map(|r| r.count as i64).sum();
    let passed: i64 = report
        .records
        .iter()
        .filter(|r| dmarc_passed(r))
        .map(|r| r.count as i64)
        .sum();
    let capped = report.records.len().min(MAX_DMARC_RECORDS_PER_REPORT);
    let report_id = uuid::Uuid::new_v4().to_string();
    let created_at = iris_auth::now();
    // Record ids are minted up front: the repository takes borrowed
    // ids, and a uuid minted inside the iterator would not live
    // long enough.
    let record_ids: Vec<String> = (0..capped)
        .map(|_| uuid::Uuid::new_v4().to_string())
        .collect();
    let records: Vec<dmarc_db::NewDmarcRecord<'_>> = report
        .records
        .iter()
        .take(capped)
        .zip(record_ids.iter())
        .map(|(r, id)| dmarc_db::NewDmarcRecord {
            id,
            source_ip: &r.source_ip,
            count: r.count as i64,
            disposition: &r.disposition,
            dkim_result: &r.dkim_result,
            spf_result: &r.spf_result,
            passed: dmarc_passed(r),
        })
        .collect();
    dmarc_db::store_report(
        pool,
        &dmarc_db::NewDmarcReport {
            id: &report_id,
            user_id,
            mailbox_id,
            message_id,
            report_id: &report.report_id,
            org_name: &report.org_name,
            domain: &report.domain,
            date_begin: report.date_begin,
            date_end: report.date_end,
            total_messages: total,
            passed_messages: passed,
            failed_messages: total - passed,
            records_stored: capped as i64,
            created_at: &created_at,
            records: &records,
        },
        MAX_DMARC_REPORTS_PER_USER,
    )
    .await
}

/// Tries one inbox message as a DMARC report: the first attachment that
/// downloads, extracts, and parses as an aggregate report is imported.
/// Anything else (not a report, too big, undecodable) is not an error;
/// the message is simply not a report.
async fn import_message(
    s: &AppState,
    creds: &Creds,
    user_id: &str,
    mailbox_id: &str,
    account: &str,
    m: &MessageSummary,
) -> Result<bool, ApiError> {
    let detail = s
        .jmap
        .get_message(&creds.user, &creds.pass, account, &m.id)
        .await?;
    for a in &detail.attachments {
        if a.size > MAX_DMARC_SCAN_ATTACHMENT_BYTES || !looks_like_report(&a.name, &a.content_type)
        {
            continue;
        }
        let bytes = s
            .jmap
            .download_blob_bytes(
                &creds.user,
                &creds.pass,
                account,
                &a.blob_id,
                &sanitized_filename(&a.name),
            )
            .await?;
        let text = match extract_text_attachment(&a.name, &a.content_type, &bytes) {
            Ok(out) => out.text,
            Err(_) => continue,
        };
        let report = match parse_aggregate_report(&text) {
            Ok(r) => r,
            Err(_) => continue,
        };
        return store_report(&s.pool, user_id, mailbox_id, &m.id, &report)
            .await
            .map_err(ApiError::from);
    }
    Ok(false)
}

/// Scans the inbox for DMARC aggregate reports and imports what is new.
/// Bounded: at most `MAX_DMARC_SCAN_MESSAGES` attachment messages,
/// newest first, one report per message. A message already imported is
/// skipped without a detail fetch.
pub(crate) async fn scan(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
) -> ApiResult {
    // Scan imports and stores reports: a write, so a shared
    // viewer cannot run it.
    let account = owned_account_write(&s, &u, &mailbox_id).await?;
    let creds = mailbox_creds(&u, &mailbox_id)?;
    check_read_limit(&s, &u).await?;
    let known: HashSet<String> =
        dmarc_db::load_known_message_ids(&s.pool, &u.user_id, &mailbox_id).await?;
    let candidates = s
        .jmap
        .list_attachment_messages(&creds.user, &creds.pass, &account, MAX_DMARC_SCAN_MESSAGES)
        .await?;
    let mut scanned = 0;
    let mut imported = 0;
    let mut skipped = 0;
    for m in &candidates {
        if known.contains(&m.id) {
            skipped += 1;
            continue;
        }
        scanned += 1;
        match import_message(&s, creds, &u.user_id, &mailbox_id, &account, m).await {
            Ok(true) => imported += 1,
            Ok(false) => skipped += 1,
            Err(e) => {
                tracing::warn!("dmarc scan: message {} failed: {}", m.id, e.1);
                skipped += 1;
            }
        }
    }
    Ok(
        Json(json!({ "scanned": scanned, "imported": imported, "skipped": skipped }))
            .into_response(),
    )
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainRow {
    pub(crate) domain: String,
    pub(crate) reports: i64,
    pub(crate) messages: i64,
    pub(crate) passed: i64,
    pub(crate) failed: i64,
    pub(crate) last_end: i64,
}

impl From<dmarc_db::DomainRow> for DomainRow {
    fn from(row: dmarc_db::DomainRow) -> Self {
        DomainRow {
            domain: row.domain,
            reports: row.reports,
            messages: row.messages,
            passed: row.passed,
            failed: row.failed,
            last_end: row.last_end,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct OffenderRow {
    pub(crate) source_ip: String,
    pub(crate) messages: i64,
    pub(crate) passed: i64,
    pub(crate) failed: i64,
}

impl From<dmarc_db::OffenderRow> for OffenderRow {
    fn from(row: dmarc_db::OffenderRow) -> Self {
        OffenderRow {
            source_ip: row.source_ip,
            messages: row.messages,
            passed: row.passed,
            failed: row.failed,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Summary {
    pub(crate) reports: i64,
    pub(crate) domains: i64,
    pub(crate) messages: i64,
    pub(crate) passed: i64,
    pub(crate) failed: i64,
    pub(crate) first_begin: Option<i64>,
    pub(crate) last_end: Option<i64>,
    pub(crate) per_domain: Vec<DomainRow>,
    pub(crate) offenders: Vec<OffenderRow>,
}

impl From<dmarc_db::DmarcSummary> for Summary {
    fn from(s: dmarc_db::DmarcSummary) -> Self {
        Summary {
            reports: s.reports,
            domains: s.domains,
            messages: s.messages,
            passed: s.passed,
            failed: s.failed,
            first_begin: s.first_begin,
            last_end: s.last_end,
            per_domain: s.per_domain.into_iter().map(DomainRow::from).collect(),
            offenders: s.offenders.into_iter().map(OffenderRow::from).collect(),
        }
    }
}

pub(crate) async fn summary(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path(mailbox_id): Path<String>,
) -> ApiResult {
    let _account = owned_account(&s, &u, &mailbox_id).await?;
    check_read_limit(&s, &u).await?;
    let summary = Summary::from(dmarc_db::load_summary(&s.pool, &u.user_id, &mailbox_id).await?);
    Ok(Json(json!({ "summary": summary })).into_response())
}

#[derive(Debug, Serialize)]
pub(crate) struct ReportRow {
    pub(crate) id: String,
    pub(crate) org_name: String,
    pub(crate) report_id: String,
    pub(crate) date_begin: i64,
    pub(crate) date_end: i64,
    pub(crate) total_messages: i64,
    pub(crate) passed_messages: i64,
    pub(crate) failed_messages: i64,
}

impl From<dmarc_db::ReportRow> for ReportRow {
    fn from(row: dmarc_db::ReportRow) -> Self {
        ReportRow {
            id: row.id,
            org_name: row.org_name,
            report_id: row.report_id,
            date_begin: row.date_begin,
            date_end: row.date_end,
            total_messages: row.total_messages,
            passed_messages: row.passed_messages,
            failed_messages: row.failed_messages,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct SourceRow {
    pub(crate) source_ip: String,
    pub(crate) messages: i64,
    pub(crate) passed: i64,
    pub(crate) failed: i64,
}

impl From<dmarc_db::SourceRow> for SourceRow {
    fn from(row: dmarc_db::SourceRow) -> Self {
        SourceRow {
            source_ip: row.source_ip,
            messages: row.messages,
            passed: row.passed,
            failed: row.failed,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainDetail {
    pub(crate) domain: String,
    pub(crate) reports: i64,
    pub(crate) messages: i64,
    pub(crate) passed: i64,
    pub(crate) failed: i64,
    pub(crate) report_list: Vec<ReportRow>,
    pub(crate) sources: Vec<SourceRow>,
}

/// A domain as it appears in a path segment: lowercase labels of letters,
/// digits and hyphens. Anything else (including an empty label, so a
/// trailing dot) is rejected before it reaches SQL.
pub(crate) fn valid_domain(domain: &str) -> bool {
    let d = domain.to_lowercase();
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

impl From<dmarc_db::DmarcDomainDetail> for DomainDetail {
    fn from(d: dmarc_db::DmarcDomainDetail) -> Self {
        DomainDetail {
            domain: d.domain,
            reports: d.reports,
            messages: d.messages,
            passed: d.passed,
            failed: d.failed,
            report_list: d.report_list.into_iter().map(ReportRow::from).collect(),
            sources: d.sources.into_iter().map(SourceRow::from).collect(),
        }
    }
}

pub(crate) async fn domain_detail(
    State(s): S,
    Extension(u): Extension<CurrentUser>,
    Path((mailbox_id, domain)): Path<(String, String)>,
) -> ApiResult {
    let _account = owned_account(&s, &u, &mailbox_id).await?;
    if !valid_domain(&domain) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "invalid_domain"));
    }
    check_read_limit(&s, &u).await?;
    let detail = dmarc_db::load_domain(&s.pool, &u.user_id, &mailbox_id, &domain.to_lowercase())
        .await?
        .map(DomainDetail::from);
    match detail {
        Some(d) => Ok(Json(json!({ "domain": d })).into_response()),
        None => Err(ApiError(StatusCode::NOT_FOUND, "not_found")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The store/summary/detail tests moved with the SQL to
    // `crates/database/src/dmarc.rs`; only the pure validation
    // stays here.
    #[test]
    fn domain_validation_rejects_garbage() {
        assert!(valid_domain("example.com"));
        assert!(valid_domain("mail.example.co.id"));
        assert!(valid_domain("EXAMPLE.COM"));
        assert!(!valid_domain(""));
        assert!(!valid_domain("example.com."));
        assert!(!valid_domain("-example.com"));
        assert!(!valid_domain("exa_mple.com"));
        assert!(!valid_domain("example.com/path"));
        assert!(!valid_domain("exa mple.com"));
        assert!(!valid_domain(".."));
    }
}
