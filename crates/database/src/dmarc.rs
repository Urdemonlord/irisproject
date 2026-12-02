//! DMARC dashboard repository (Pakem Finding 001, slice 7).
//!
//! Reports arrive as mail and are stored per user *and* per
//! mailbox. The dashboard never re-imports a report: the same
//! message, or the same report id / domain / window, is one row
//! (UNIQUEs in migration 006). The totals count every record in
//! the report even when the stored rows are capped, so the totals
//! stay right while the drill-down stays bounded.
//!
//! `store_report` runs header + records in one BEGIN IMMEDIATE
//! transaction. Before slice 7 it ran without a transaction: a
//! failure mid-loop left a report row without records, and the
//! scan's known-message set skipped that message forever, so the
//! drill-down stayed empty while the totals looked right (§15
//! diagnosis, hole 2). The cap check runs inside the same
//! transaction, so two concurrent scans cannot both pass it.
//!
//! This crate has no serde and no iris-mail dependency, so the
//! response shapes (`Summary`, `DomainDetail`) stay in
//! `apps/api/src/dmarc.rs` and are converted from the row structs
//! here; the parsed report arrives as `NewDmarcReport`, with the
//! totals and per-record pass flags already computed by the
//! caller (it owns `dmarc_passed`).

use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;
use std::collections::HashSet;

/// One per-source row to store: the parsed `<record>` plus the id
/// the caller minted for it (this crate has no uuid).
pub struct NewDmarcRecord<'a> {
    pub id: &'a str,
    pub source_ip: &'a str,
    pub count: i64,
    pub disposition: &'a str,
    pub dkim_result: &'a str,
    pub spf_result: &'a str,
    pub passed: bool,
}

/// One parsed aggregate report to store: the header values plus the
/// records, already capped to `MAX_DMARC_RECORDS_PER_REPORT` by the
/// caller. Totals count every record in the report, even the ones
/// past the cap.
pub struct NewDmarcReport<'a> {
    pub id: &'a str,
    pub user_id: &'a str,
    pub mailbox_id: &'a str,
    pub message_id: &'a str,
    pub report_id: &'a str,
    pub org_name: &'a str,
    pub domain: &'a str,
    pub date_begin: i64,
    pub date_end: i64,
    pub total_messages: i64,
    pub passed_messages: i64,
    pub failed_messages: i64,
    pub records_stored: i64,
    pub created_at: &'a str,
    pub records: &'a [NewDmarcRecord<'a>],
}

/// Stores one parsed report and its per-source rows. Returns `true`
/// when the report is new, `false` when it was already imported
/// (same message or same report id / domain / window) or the user's
/// report cap is hit. The cap is a parameter, not a constant: this
/// crate has no config dependency.
pub async fn store_report(
    pool: &SqlitePool,
    report: &NewDmarcReport<'_>,
    max_reports_per_user: i64,
) -> Result<bool, SqlxError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dmarc_reports WHERE user_id = ?")
        .bind(report.user_id)
        .fetch_one(&mut *tx)
        .await?;
    if count >= max_reports_per_user {
        tx.rollback().await?;
        return Ok(false);
    }
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO dmarc_reports
            (id, user_id, mailbox_id, message_id, report_id, org_name, domain,
             date_begin, date_end, total_messages, passed_messages, failed_messages,
             records_stored, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(report.id)
    .bind(report.user_id)
    .bind(report.mailbox_id)
    .bind(report.message_id)
    .bind(report.report_id)
    .bind(report.org_name)
    .bind(report.domain)
    .bind(report.date_begin)
    .bind(report.date_end)
    .bind(report.total_messages)
    .bind(report.passed_messages)
    .bind(report.failed_messages)
    .bind(report.records_stored)
    .bind(report.created_at)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 0 {
        tx.rollback().await?;
        return Ok(false);
    }
    for r in report.records {
        sqlx::query(
            "INSERT INTO dmarc_records
                (id, report_id, source_ip, count, disposition, dkim_result, spf_result, passed)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(r.id)
        .bind(report.id)
        .bind(r.source_ip)
        .bind(r.count)
        .bind(r.disposition)
        .bind(r.dkim_result)
        .bind(r.spf_result)
        .bind(r.passed as i64)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// The message ids this user already imported from this mailbox:
/// the scan skips them without a detail fetch.
pub async fn load_known_message_ids(
    pool: &SqlitePool,
    user_id: &str,
    mailbox_id: &str,
) -> Result<HashSet<String>, SqlxError> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT message_id FROM dmarc_reports WHERE user_id = ? AND mailbox_id = ?",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .fetch_all(pool)
    .await?;
    Ok(ids.into_iter().collect())
}

/// One per-domain aggregate row of a summary.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct DomainRow {
    pub domain: String,
    pub reports: i64,
    pub messages: i64,
    pub passed: i64,
    pub failed: i64,
    pub last_end: i64,
}

/// One worst-offender row of a summary: a source IP and its
/// pass/fail split.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct OffenderRow {
    pub source_ip: String,
    pub messages: i64,
    pub passed: i64,
    pub failed: i64,
}

/// The dashboard summary for one user and mailbox: totals plus the
/// per-domain breakdown and the 10 worst offenders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcSummary {
    pub reports: i64,
    pub domains: i64,
    pub messages: i64,
    pub passed: i64,
    pub failed: i64,
    pub first_begin: Option<i64>,
    pub last_end: Option<i64>,
    pub per_domain: Vec<DomainRow>,
    pub offenders: Vec<OffenderRow>,
}

pub async fn load_summary(
    pool: &SqlitePool,
    user_id: &str,
    mailbox_id: &str,
) -> Result<DmarcSummary, SqlxError> {
    let (reports, domains, messages, passed, failed, first_begin, last_end): (
        i64,
        i64,
        i64,
        i64,
        i64,
        Option<i64>,
        Option<i64>,
    ) = sqlx::query_as(
        "SELECT COUNT(*), COUNT(DISTINCT domain),
                COALESCE(SUM(total_messages), 0), COALESCE(SUM(passed_messages), 0),
                COALESCE(SUM(failed_messages), 0), MIN(date_begin), MAX(date_end)
         FROM dmarc_reports WHERE user_id = ? AND mailbox_id = ?",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .fetch_one(pool)
    .await?;
    let per_domain: Vec<DomainRow> = sqlx::query_as(
        "SELECT domain, COUNT(*) AS reports,
                COALESCE(SUM(total_messages), 0) AS messages,
                COALESCE(SUM(passed_messages), 0) AS passed,
                COALESCE(SUM(failed_messages), 0) AS failed,
                MAX(date_end) AS last_end
         FROM dmarc_reports WHERE user_id = ? AND mailbox_id = ?
         GROUP BY domain ORDER BY messages DESC",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .fetch_all(pool)
    .await?;
    let offenders: Vec<OffenderRow> = sqlx::query_as(
        "SELECT r.source_ip,
                COALESCE(SUM(r.count), 0) AS messages,
                COALESCE(SUM(CASE WHEN r.passed = 1 THEN r.count ELSE 0 END), 0) AS passed,
                COALESCE(SUM(CASE WHEN r.passed = 0 THEN r.count ELSE 0 END), 0) AS failed
         FROM dmarc_records r
         JOIN dmarc_reports p ON p.id = r.report_id
         WHERE p.user_id = ? AND p.mailbox_id = ?
         GROUP BY r.source_ip
         ORDER BY failed DESC, messages DESC LIMIT 10",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .fetch_all(pool)
    .await?;
    Ok(DmarcSummary {
        reports,
        domains,
        messages,
        passed,
        failed,
        first_begin,
        last_end,
        per_domain,
        offenders,
    })
}

/// One report row of a domain detail page.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ReportRow {
    pub id: String,
    pub org_name: String,
    pub report_id: String,
    pub date_begin: i64,
    pub date_end: i64,
    pub total_messages: i64,
    pub passed_messages: i64,
    pub failed_messages: i64,
}

/// One per-source aggregate row of a domain detail page.
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct SourceRow {
    pub source_ip: String,
    pub messages: i64,
    pub passed: i64,
    pub failed: i64,
}

/// The drill-down for one domain: totals, the report list, and the
/// per-source split. `None` when the user has no report for the
/// domain in this mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcDomainDetail {
    pub domain: String,
    pub reports: i64,
    pub messages: i64,
    pub passed: i64,
    pub failed: i64,
    pub report_list: Vec<ReportRow>,
    pub sources: Vec<SourceRow>,
}

pub async fn load_domain(
    pool: &SqlitePool,
    user_id: &str,
    mailbox_id: &str,
    domain: &str,
) -> Result<Option<DmarcDomainDetail>, SqlxError> {
    let totals: Option<(i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(total_messages), 0),
                COALESCE(SUM(passed_messages), 0), COALESCE(SUM(failed_messages), 0)
         FROM dmarc_reports WHERE user_id = ? AND mailbox_id = ? AND domain = ?",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .bind(domain)
    .fetch_optional(pool)
    .await?;
    let (reports, messages, passed, failed) = match totals {
        Some((0, _, _, _)) | None => return Ok(None),
        Some(t) => t,
    };
    let report_list: Vec<ReportRow> = sqlx::query_as(
        "SELECT id, org_name, report_id, date_begin, date_end,
                total_messages, passed_messages, failed_messages
         FROM dmarc_reports WHERE user_id = ? AND mailbox_id = ? AND domain = ?
         ORDER BY date_end DESC",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .bind(domain)
    .fetch_all(pool)
    .await?;
    let sources: Vec<SourceRow> = sqlx::query_as(
        "SELECT r.source_ip,
                COALESCE(SUM(r.count), 0) AS messages,
                COALESCE(SUM(CASE WHEN r.passed = 1 THEN r.count ELSE 0 END), 0) AS passed,
                COALESCE(SUM(CASE WHEN r.passed = 0 THEN r.count ELSE 0 END), 0) AS failed
         FROM dmarc_records r
         JOIN dmarc_reports p ON p.id = r.report_id
         WHERE p.user_id = ? AND p.mailbox_id = ? AND p.domain = ?
         GROUP BY r.source_ip ORDER BY messages DESC",
    )
    .bind(user_id)
    .bind(mailbox_id)
    .bind(domain)
    .fetch_all(pool)
    .await?;
    Ok(Some(DmarcDomainDetail {
        domain: domain.to_string(),
        reports,
        messages,
        passed,
        failed,
        report_list,
        sources,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    async fn seed_user(pool: &SqlitePool, user_id: &str) {
        sqlx::query(
            "INSERT INTO app_users (id, email, display_name, created_at, updated_at) \
             VALUES (?, ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .bind(user_id)
        .bind(format!("{user_id}@example.com"))
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
    }

    fn fixture_report<'a>(
        id: &'a str,
        message_id: &'a str,
        records: &'a [NewDmarcRecord<'a>],
    ) -> NewDmarcReport<'a> {
        NewDmarcReport {
            id,
            user_id: "u1",
            mailbox_id: "mb1",
            message_id,
            report_id: "123456789",
            org_name: "google.com",
            domain: "example.com",
            date_begin: 1761705600,
            date_end: 1761792000,
            total_messages: 45,
            passed_messages: 42,
            failed_messages: 3,
            records_stored: 2,
            created_at: "2026-01-01T00:00:00Z",
            records,
        }
    }

    fn fixture_records(prefix: &str) -> Vec<NewDmarcRecord<'_>> {
        vec![
            NewDmarcRecord {
                id: Box::leak(format!("{prefix}-r1").into_boxed_str()),
                source_ip: "192.0.2.10",
                count: 42,
                disposition: "none",
                dkim_result: "pass",
                spf_result: "pass",
                passed: true,
            },
            NewDmarcRecord {
                id: Box::leak(format!("{prefix}-r2").into_boxed_str()),
                source_ip: "203.0.113.7",
                count: 3,
                disposition: "quarantine",
                dkim_result: "fail",
                spf_result: "fail",
                passed: false,
            },
        ]
    }

    #[tokio::test]
    async fn store_is_idempotent_and_summary_aggregates() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "u1").await;
        let records = fixture_records("a");
        let report = fixture_report("rep1", "msg1", &records);
        assert!(store_report(&pool, &report, 1000).await.unwrap());
        // Same message again: already imported.
        assert!(!store_report(&pool, &report, 1000).await.unwrap());
        // Same report id / domain / window via another message: also one row.
        let report2 = fixture_report("rep2", "msg2", &records);
        assert!(!store_report(&pool, &report2, 1000).await.unwrap());
        let s = load_summary(&pool, "u1", "mb1").await.unwrap();
        assert_eq!(s.reports, 1);
        assert_eq!(s.domains, 1);
        assert_eq!(s.messages, 45);
        assert_eq!(s.passed, 42);
        assert_eq!(s.failed, 3);
        assert_eq!(s.per_domain.len(), 1);
        assert_eq!(s.per_domain[0].domain, "example.com");
        // Worst offender first: the failing source, 3 failed of 3.
        assert_eq!(s.offenders.len(), 2);
        assert_eq!(s.offenders[0].source_ip, "203.0.113.7");
        assert_eq!(s.offenders[0].failed, 3);
        assert_eq!(s.offenders[1].source_ip, "192.0.2.10");
        assert_eq!(s.offenders[1].failed, 0);
    }

    #[tokio::test]
    async fn summary_and_detail_are_isolated_per_user_and_mailbox() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "u1").await;
        seed_user(&pool, "u2").await;
        let records = fixture_records("b1");
        let report = fixture_report("rep1", "msg1", &records);
        assert!(store_report(&pool, &report, 1000).await.unwrap());
        // Same report content for another user and another mailbox: separate rows.
        // Each stored report needs its own record ids (dmarc_records.id is global).
        let records_u2 = fixture_records("b2");
        let mut report_u2 = fixture_report("rep2", "msg1", &records_u2);
        report_u2.user_id = "u2";
        assert!(store_report(&pool, &report_u2, 1000).await.unwrap());
        let records_mb2 = fixture_records("b3");
        let mut report_mb2 = fixture_report("rep3", "msg1", &records_mb2);
        report_mb2.mailbox_id = "mb2";
        assert!(store_report(&pool, &report_mb2, 1000).await.unwrap());
        assert_eq!(load_summary(&pool, "u1", "mb1").await.unwrap().reports, 1);
        assert_eq!(load_summary(&pool, "u2", "mb1").await.unwrap().reports, 1);
        assert_eq!(load_summary(&pool, "u1", "mb2").await.unwrap().reports, 1);
        assert_eq!(load_summary(&pool, "u1", "mb9").await.unwrap().reports, 0);
        let d = load_domain(&pool, "u1", "mb1", "example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.reports, 1);
        assert_eq!(d.messages, 45);
        assert_eq!(d.sources.len(), 2);
        assert_eq!(d.sources[0].source_ip, "192.0.2.10");
        assert_eq!(d.sources[0].messages, 42);
        assert_eq!(d.report_list.len(), 1);
        assert_eq!(d.report_list[0].report_id, "123456789");
        // No such domain for this user: not found, not an empty page.
        assert!(load_domain(&pool, "u1", "mb1", "other.com")
            .await
            .unwrap()
            .is_none());
        assert!(load_domain(&pool, "u2", "mb1", "other.com")
            .await
            .unwrap()
            .is_none());
        // Known ids are per user and mailbox: u1/mb2 has its own
        // msg1 row (same message, other mailbox), u2/mb2 has none.
        assert!(load_known_message_ids(&pool, "u1", "mb2")
            .await
            .unwrap()
            .contains("msg1"));
        assert!(!load_known_message_ids(&pool, "u2", "mb2")
            .await
            .unwrap()
            .contains("msg1"));
    }

    #[tokio::test]
    async fn store_cap_refuses_when_full() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "u1").await;
        let records = fixture_records("c");
        let report = fixture_report("rep1", "msg1", &records);
        assert!(!store_report(&pool, &report, 0).await.unwrap());
        assert_eq!(load_summary(&pool, "u1", "mb1").await.unwrap().reports, 0);
    }

    #[tokio::test]
    async fn store_is_atomic_when_a_record_fails() {
        // §15 diagnosis, hole 2: before slice 7 the header INSERT
        // and the records loop ran without a transaction, so a
        // mid-loop failure left a report row without records. With
        // the tx, a bad record rolls the header back too.
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "u1").await;
        let bad = vec![
            NewDmarcRecord {
                id: "r1",
                source_ip: "192.0.2.10",
                count: 42,
                disposition: "none",
                dkim_result: "pass",
                spf_result: "pass",
                passed: true,
            },
            // A duplicate record id: the second INSERT fails on the
            // primary key, inside the same transaction.
            NewDmarcRecord {
                id: "r1",
                source_ip: "203.0.113.7",
                count: 3,
                disposition: "quarantine",
                dkim_result: "fail",
                spf_result: "fail",
                passed: false,
            },
        ];
        let report = fixture_report("rep1", "msg1", &bad);
        assert!(store_report(&pool, &report, 1000).await.is_err());
        assert_eq!(load_summary(&pool, "u1", "mb1").await.unwrap().reports, 0);
        assert!(load_known_message_ids(&pool, "u1", "mb1")
            .await
            .unwrap()
            .is_empty());
    }
}
