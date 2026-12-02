use crate::integration_apps::{scope_allowed, IntegrationApp};
use iris_auth as auth;
use iris_database::integration as integration_db;
use sqlx::SqlitePool;

/// Key ids are the 32 lowercase hex characters minted at creation.
pub(crate) fn valid_key_id(key_id: &str) -> bool {
    key_id.len() == 32
        && key_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) async fn issue(
    pool: &SqlitePool,
    apps: &[IntegrationApp],
    app_id: &str,
    scopes_arg: &str,
    expires_days: u32,
    daily_limit: u32,
) -> Result<auth::GeneratedApiKey, &'static str> {
    if crate::integration_apps::app(apps, app_id).is_none() {
        return Err("unsupported_app");
    }
    if !(1..=365).contains(&expires_days) || !(1..=10_000).contains(&daily_limit) {
        return Err("invalid_limits");
    }
    let scopes: Vec<&str> = scopes_arg.split(',').collect();
    if scopes.is_empty()
        || scopes.len() > 4
        || scopes
            .iter()
            .any(|scope| !scope_allowed(apps, app_id, scope))
        || scopes
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != scopes.len()
        || !scopes
            .iter()
            .any(|scope| scope.starts_with("email:template:"))
    {
        return Err("invalid_scopes");
    }

    let generated = auth::generate_api_key();
    let now = auth::now();
    let expiry = (chrono::Utc::now() + chrono::Duration::days(i64::from(expires_days)))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    // The mint is one repository transaction with an EXISTS guard,
    // so a delete that commits between the snapshot check above and
    // this insert refuses the mint instead of leaving an orphan
    // key: see `insert_key_if_app_exists`.
    let inserted = integration_db::insert_key_if_app_exists(
        pool,
        &integration_db::NewKey {
            key_id: generated.key_id.clone(),
            app_id: app_id.to_string(),
            token_hash: generated.token_hash.clone(),
            scopes_json: serde_json::to_string(&scopes).map_err(|_| "internal_error")?,
            created_at: now,
            expires_at: expiry,
            daily_limit: i64::from(daily_limit),
        },
    )
    .await
    .map_err(|_| "internal_error")?;
    if !inserted {
        return Err("unsupported_app");
    }
    Ok(generated)
}

/// Revoke an active key. The transactional endpoint authenticates with
/// `WHERE key_id=? AND status='active'`, so a revoked key fails auth
/// from this write on. Shared by the CLI and the admin dashboard.
/// One conditional UPDATE through the repository, so two concurrent
/// revokes cannot both succeed.
pub(crate) async fn revoke(pool: &SqlitePool, key_id: &str) -> Result<(), &'static str> {
    if !valid_key_id(key_id) {
        return Err("invalid_key_id");
    }
    let revoked = integration_db::revoke_key(pool, key_id, &auth::now())
        .await
        .map_err(|_| "internal_error")?;
    if revoked {
        Ok(())
    } else {
        Err("key_not_active")
    }
}

/// Local operator command: returns a new plaintext token exactly once to the caller.
pub(crate) async fn run(pool: &SqlitePool, args: &[String]) -> Result<String, String> {
    // The CLI reads the same database registry the server seeds and
    // the dashboard manages, so a key minted here works for apps
    // registered from the dashboard too.
    let apps = crate::integration_apps::load_apps(pool)
        .await
        .map_err(|err| err.to_string())?;
    match args {
        [action, app_id, days, limit, scopes] if action == "create" => {
            let expires_days = days.parse().map_err(|_| "invalid_limits".to_string())?;
            let daily_limit = limit.parse().map_err(|_| "invalid_limits".to_string())?;
            let generated = issue(pool, &apps, app_id, scopes, expires_days, daily_limit)
                .await
                .map_err(|err| err.to_string())?;
            Ok(format!("key_id={}\ntoken={}\n", generated.key_id, generated.token))
        }
        [action, key_id] if action == "revoke" => {
            revoke(pool, key_id).await.map_err(|err| err.to_string())?;
            Ok(format!("revoked key_id={key_id}\n"))
        }
        _ => Err(format!(
            "usage: integration-key create <{}> <expires-days> <daily-limit> <comma-separated-scopes> | integration-key revoke <key-id>",
            crate::integration_apps::app_id_choices(&apps)
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn creates_and_revokes_an_app_scoped_key_without_storing_plaintext() {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        let apps = crate::integration_apps::default_registry();
        // The mint's EXISTS guard needs the app row in the database,
        // not just in the in-memory registry: seed the example
        // registry the way startup does.
        crate::integration_apps::seed_registry(&pool, None)
            .await
            .unwrap();
        let generated = issue(
            &pool,
            &apps,
            "alpha",
            "email:template:auth.verify,email:status",
            30,
            25,
        )
        .await
        .unwrap();
        let row: (String, String, String, String, i64) = sqlx::query_as(
            "SELECT app_id,token_hash,scopes_json,status,daily_send_limit FROM integration_keys WHERE key_id=?",
        )
        .bind(&generated.key_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(row.0, "alpha");
        assert_eq!(row.1, generated.token_hash);
        assert_ne!(row.1, generated.token);
        assert_eq!(row.2, "[\"email:template:auth.verify\",\"email:status\"]");
        assert_eq!(row.3, "active");
        assert_eq!(row.4, 25);

        revoke(&pool, &generated.key_id).await.unwrap();
        let status: String =
            sqlx::query_scalar("SELECT status FROM integration_keys WHERE key_id=?")
                .bind(&generated.key_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "revoked");
        assert_eq!(
            revoke(&pool, &generated.key_id).await,
            Err("key_not_active")
        );
    }

    #[tokio::test]
    async fn rejects_cross_app_scopes_and_unbounded_limits() {
        let pool = iris_database::init_pool("sqlite::memory:").await.unwrap();
        let apps = crate::integration_apps::default_registry();
        assert_eq!(
            issue(&pool, &apps, "beta", "email:template:auth.verify", 30, 10)
                .await
                .err(),
            Some("invalid_scopes")
        );
        assert_eq!(
            issue(&pool, &apps, "alpha", "email:template:auth.verify", 366, 10)
                .await
                .err(),
            Some("invalid_limits")
        );
        assert_eq!(
            issue(
                &pool,
                &apps,
                "alpha",
                "email:template:auth.verify",
                30,
                10_001
            )
            .await
            .err(),
            Some("invalid_limits")
        );
        // An app that is not in the registry at all cannot get a key.
        assert_eq!(
            issue(
                &pool,
                &apps,
                "nosuchapp",
                "email:template:auth.verify",
                30,
                10
            )
            .await
            .err(),
            Some("unsupported_app")
        );
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM integration_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(rows, 0);
    }
}
