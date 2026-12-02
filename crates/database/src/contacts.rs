//! Address book repository (Pakem Finding 001, slice 7).
//!
//! One contact list per user, shared across their mailboxes. Every
//! query filters by `user_id`, so a user only ever sees their own
//! contacts. The pure validation (`clean_name`, `clean_email`,
//! `like_pattern`) stays in `apps/api/src/contacts.rs`: this crate
//! has no serde, no clock, and no uuid, so ids and timestamps arrive
//! as caller-supplied strings, exactly like `temp.rs` and
//! `sending.rs`.
//!
//! Invariants: at most `MAX_CONTACTS_PER_USER` contacts per user
//! (enforced by the single-statement INSERT...SELECT in
//! `insert_contact`, so the cap holds under concurrent creates),
//! one email per user (UNIQUE (user_id, email), migration 005).
//! `update_contact` has no dup pre-check inside a transaction on
//! purpose: the pre-check lives in the orchestrator and the UNIQUE
//! backstop is the arbiter; a concurrent duplicate surfaces as a
//! unique-violation error, which the orchestrator maps to 409
//! `contact_exists` instead of a 500.

use sqlx::sqlite::SqlitePool;
use sqlx::Error as SqlxError;

/// One row of `contacts`, as the API renders it (without serde:
/// the handler converts this into its own `Contact`).
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ContactRow {
    pub id: String,
    pub name: String,
    pub email: String,
}

/// Everything one contact insert saves: the row plus the cap it
/// must fit under. The cap is a parameter, not a constant: this
/// crate has no config dependency (see `temp::check_temp_create_limits`).
pub struct NewContact<'a> {
    pub id: &'a str,
    pub user_id: &'a str,
    pub name: &'a str,
    pub email: &'a str,
    pub created_at: &'a str,
    pub max_per_user: i64,
}

/// The user's contacts, newest names first (NOCASE); with a
/// pattern, only rows whose name or email contains it (the pattern
/// is already LIKE-escaped by the caller, `%` included).
pub async fn list_contacts(
    pool: &SqlitePool,
    user_id: &str,
    pattern: Option<&str>,
    limit: i64,
) -> Result<Vec<ContactRow>, SqlxError> {
    match pattern {
        Some(pat) => {
            sqlx::query_as::<_, ContactRow>(
                "SELECT id, name, email FROM contacts WHERE user_id=? \
                 AND (name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\') \
                 ORDER BY name COLLATE NOCASE, email LIMIT ?",
            )
            .bind(user_id)
            .bind(pat)
            .bind(pat)
            .bind(limit)
            .fetch_all(pool)
            .await
        }
        None => {
            sqlx::query_as::<_, ContactRow>(
                "SELECT id, name, email FROM contacts WHERE user_id=? \
                 ORDER BY name COLLATE NOCASE, email LIMIT ?",
            )
            .bind(user_id)
            .bind(limit)
            .fetch_all(pool)
            .await
        }
    }
}

/// Insert one contact. One statement, so the cap holds under
/// concurrent creates: the row lands only when the user is under
/// the cap and the email is not already theirs. Returns `false`
/// when nothing was inserted (cap hit or duplicate); the caller
/// tells the two apart with `contact_email_exists`.
pub async fn insert_contact(
    pool: &SqlitePool,
    contact: &NewContact<'_>,
) -> Result<bool, SqlxError> {
    let r = sqlx::query(
        "INSERT INTO contacts (id, user_id, name, email, created_at, updated_at) \
         SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM contacts WHERE user_id = ?) < ? \
         AND NOT EXISTS (SELECT 1 FROM contacts WHERE user_id = ? AND email = ?)",
    )
    .bind(contact.id)
    .bind(contact.user_id)
    .bind(contact.name)
    .bind(contact.email)
    .bind(contact.created_at)
    .bind(contact.created_at)
    .bind(contact.user_id)
    .bind(contact.max_per_user)
    .bind(contact.user_id)
    .bind(contact.email)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// True when the user already has a contact with this email.
/// Read-only; only used to tell a duplicate apart from a cap hit
/// after `insert_contact` returns `false`.
pub async fn contact_email_exists(
    pool: &SqlitePool,
    user_id: &str,
    email: &str,
) -> Result<bool, SqlxError> {
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM contacts WHERE user_id=? AND email=?")
        .bind(user_id)
        .bind(email)
        .fetch_one(pool)
        .await?;
    Ok(n > 0)
}

/// One contact by id, only when it belongs to this user.
pub async fn load_contact(
    pool: &SqlitePool,
    id: &str,
    user_id: &str,
) -> Result<Option<ContactRow>, SqlxError> {
    sqlx::query_as::<_, ContactRow>("SELECT id, name, email FROM contacts WHERE id=? AND user_id=?")
        .bind(id)
        .bind(user_id)
        .fetch_optional(pool)
        .await
}

/// True when another of the user's contacts already has this
/// email. Read-only; the UPDATE itself is still guarded by the
/// UNIQUE backstop, so a concurrent duplicate is a unique-violation
/// error, not a silent overwrite.
pub async fn contact_email_taken_by_other(
    pool: &SqlitePool,
    user_id: &str,
    email: &str,
    id: &str,
) -> Result<bool, SqlxError> {
    let n: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM contacts WHERE user_id=? AND email=? AND id<>?")
            .bind(user_id)
            .bind(email)
            .bind(id)
            .fetch_one(pool)
            .await?;
    Ok(n > 0)
}

/// Update a contact's name and/or email (`None` keeps the current
/// value). Returns `false` when the row is gone (or not this
/// user's). A unique-violation error means a concurrent update took
/// the email first; the caller maps it to 409.
pub async fn update_contact(
    pool: &SqlitePool,
    id: &str,
    user_id: &str,
    name: Option<&str>,
    email: Option<&str>,
    now: &str,
) -> Result<bool, SqlxError> {
    let r = sqlx::query(
        "UPDATE contacts SET name=COALESCE(?, name), email=COALESCE(?, email), updated_at=? \
         WHERE id=? AND user_id=?",
    )
    .bind(name)
    .bind(email)
    .bind(now)
    .bind(id)
    .bind(user_id)
    .execute(pool)
    .await?;
    Ok(r.rows_affected() > 0)
}

/// Delete one contact. Returns `false` when the id is unknown or
/// not this user's.
pub async fn delete_contact(pool: &SqlitePool, id: &str, user_id: &str) -> Result<bool, SqlxError> {
    let r = sqlx::query("DELETE FROM contacts WHERE id=? AND user_id=?")
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init_pool;

    async fn seed_user(pool: &SqlitePool, id: &str) {
        sqlx::query(
            "INSERT INTO app_users (id, email, display_name, created_at, updated_at) \
             VALUES (?, ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
        )
        .bind(id)
        .bind(format!("{id}@example.test"))
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    }

    fn new_contact<'a>(
        id: &'a str,
        user_id: &'a str,
        name: &'a str,
        email: &'a str,
    ) -> NewContact<'a> {
        NewContact {
            id,
            user_id,
            name,
            email,
            created_at: "2026-01-01T00:00:00Z",
            max_per_user: 500,
        }
    }

    #[tokio::test]
    async fn insert_list_and_delete_round_trip() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice").await;
        assert!(
            insert_contact(&pool, &new_contact("c1", "alice", "Bob", "bob@example.com"))
                .await
                .unwrap()
        );
        assert!(
            insert_contact(&pool, &new_contact("c2", "alice", "Ada", "ada@example.com"))
                .await
                .unwrap()
        );
        let all = list_contacts(&pool, "alice", None, 10).await.unwrap();
        // Ordered by name, not by insertion.
        assert_eq!(
            all.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(),
            vec!["Ada", "Bob"]
        );
        let found = list_contacts(&pool, "alice", Some("%ada%"), 10)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].email, "ada@example.com");
        assert!(delete_contact(&pool, "c1", "alice").await.unwrap());
        assert!(!delete_contact(&pool, "c1", "alice").await.unwrap());
        assert_eq!(
            list_contacts(&pool, "alice", None, 10).await.unwrap().len(),
            1
        );
    }

    #[tokio::test]
    async fn insert_duplicate_returns_false_and_exists_tells_why() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice").await;
        assert!(
            insert_contact(&pool, &new_contact("c1", "alice", "Ada", "ada@example.com"))
                .await
                .unwrap()
        );
        assert!(!insert_contact(
            &pool,
            &new_contact("c2", "alice", "Ada 2", "ada@example.com")
        )
        .await
        .unwrap());
        assert!(contact_email_exists(&pool, "alice", "ada@example.com")
            .await
            .unwrap());
        assert!(!contact_email_exists(&pool, "alice", "nobody@example.com")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn insert_cap_returns_false_when_full() {
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice").await;
        let mut contact = new_contact("c1", "alice", "Ada", "ada@example.com");
        contact.max_per_user = 0;
        assert!(!insert_contact(&pool, &contact).await.unwrap());
        assert!(!contact_email_exists(&pool, "alice", "ada@example.com")
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn update_concurrent_duplicate_is_a_unique_violation() {
        // The §15 diagnosis hole 1: two updates racing to the same
        // email both pass the pre-check; the UNIQUE backstop must
        // refuse the second one, and the caller maps that error to
        // 409 instead of a 500.
        let pool = init_pool("sqlite::memory:").await.unwrap();
        seed_user(&pool, "alice").await;
        insert_contact(&pool, &new_contact("c1", "alice", "Ada", "ada@example.com"))
            .await
            .unwrap();
        insert_contact(&pool, &new_contact("c2", "alice", "Bob", "bob@example.com"))
            .await
            .unwrap();
        assert!(
            !contact_email_taken_by_other(&pool, "alice", "bob@example.com", "c2")
                .await
                .unwrap()
        );
        assert!(
            contact_email_taken_by_other(&pool, "alice", "bob@example.com", "c1")
                .await
                .unwrap()
        );
        let err = update_contact(
            &pool,
            "c1",
            "alice",
            None,
            Some("bob@example.com"),
            "2026-01-02T00:00:00Z",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, SqlxError::Database(d) if d.is_unique_violation()),
            "expected a unique violation, got {err}"
        );
        // The loser kept its old email.
        assert_eq!(
            load_contact(&pool, "c1", "alice")
                .await
                .unwrap()
                .unwrap()
                .email,
            "ada@example.com"
        );
        // A name-only update still works.
        assert!(update_contact(
            &pool,
            "c1",
            "alice",
            Some("Ada L."),
            None,
            "2026-01-02T00:00:00Z"
        )
        .await
        .unwrap());
        assert_eq!(
            load_contact(&pool, "c1", "alice")
                .await
                .unwrap()
                .unwrap()
                .name,
            "Ada L."
        );
        // Another user's contact is invisible: load None, update false.
        assert!(load_contact(&pool, "c1", "bob").await.unwrap().is_none());
        assert!(
            !update_contact(&pool, "c1", "bob", Some("X"), None, "2026-01-02T00:00:00Z")
                .await
                .unwrap()
        );
    }
}
