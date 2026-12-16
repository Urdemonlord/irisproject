//! Company domain mirror (Slice 4). Stalwart owns the domain and
//! its DKIM keys; SQLite mirrors name plus Stalwart id and caches
//! the last DNS check JSON for the Admin UI.

use sqlx::{Row, SqlitePool};

use crate::session::SqliteTx;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanyDomain {
    pub id: String,
    pub name: String,
    pub stalwart_domain_id: String,
    pub created_at: String,
    pub last_checked_at: Option<String>,
    pub last_check_json: Option<String>,
}

fn row_to_domain(row: &sqlx::sqlite::SqliteRow) -> CompanyDomain {
    CompanyDomain {
        id: row.get("id"),
        name: row.get("name"),
        stalwart_domain_id: row.get("stalwart_domain_id"),
        created_at: row.get("created_at"),
        last_checked_at: row.get("last_checked_at"),
        last_check_json: row.get("last_check_json"),
    }
}

const COLUMNS: &str = "id, name, stalwart_domain_id, created_at, last_checked_at, last_check_json";

pub async fn list_domains(pool: &SqlitePool) -> Result<Vec<CompanyDomain>, sqlx::Error> {
    let rows = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM company_domains ORDER BY name"
    ))
    .fetch_all(pool)
    .await?;
    Ok(rows.iter().map(row_to_domain).collect())
}

pub async fn load_domain(
    pool: &SqlitePool,
    id: &str,
) -> Result<Option<CompanyDomain>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM company_domains WHERE id = ?"
    ))
    .bind(id)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(row_to_domain))
}

pub async fn load_domain_by_name(
    pool: &SqlitePool,
    name: &str,
) -> Result<Option<CompanyDomain>, sqlx::Error> {
    let row = sqlx::query(&format!(
        "SELECT {COLUMNS} FROM company_domains WHERE name = ?"
    ))
    .bind(name)
    .fetch_optional(pool)
    .await?;
    Ok(row.as_ref().map(row_to_domain))
}

pub async fn insert_domain_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
    name: &str,
    stalwart_domain_id: &str,
    created_by: &str,
    now: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO company_domains \
         (id, name, stalwart_domain_id, created_by, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(id)
    .bind(name)
    .bind(stalwart_domain_id)
    .bind(created_by)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn save_check_tx(
    tx: &mut SqliteTx<'_>,
    id: &str,
    checked_at: &str,
    check_json: &str,
) -> Result<(), sqlx::Error> {
    // Monotonic: a slow older check finishing after a newer
    // one must not overwrite the newer cached result.
    // Timestamps are UTC RFC 3339, so text order is time order.
    sqlx::query(
        "UPDATE company_domains SET last_checked_at = ?, last_check_json = ? \
         WHERE id = ? AND (last_checked_at IS NULL OR last_checked_at <= ?)",
    )
    .bind(checked_at)
    .bind(check_json)
    .bind(id)
    .bind(checked_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
