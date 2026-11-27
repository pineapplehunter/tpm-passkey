use super::*;

#[test]
fn exhausted_counter_does_not_mark_nv_credential_used() -> Result<()> {
    let mut state = Contents::default();
    let id = vec![1];
    state.credentials.push(crate::store::tests::test_credential(
        id.clone(),
        "example.com",
        u32::MAX - 1,
    ));
    state.sync_listing("created")?;
    state.record_assertion(&id, u32::MAX - 1)?;
    state.sync_listing("last success")?;
    assert!(state.record_assertion(&id, u32::MAX).is_err());
    state.sync_listing("after refusal")?;
    assert_eq!(state.credentials[0].sign_count, u32::MAX);
    assert_eq!(
        state
            .summary(&state.credentials[0])?
            .last_used_at
            .as_deref(),
        Some("last success")
    );
    Ok(())
}

#[test]
fn namespace_mac_covers_generation_and_payload_before_read_or_sql_cleanup() -> Result<()> {
    let mut random = [0; 16];
    getrandom::fill(&mut random)?;
    let run = std::env::temp_dir().join(format!("pnv2-sql-test-{}", hex::encode(random)));
    fs::DirBuilder::new().mode(0o700).create(&run)?;
    let dir = run.join("store");
    let ns = NvNamespace::acquire(dir.clone(), 0x01500001, [1; 32], &run)?;
    fs::create_dir(&dir)?;
    fs::File::create_new(dir.join(MARKER))?;
    fs::File::create_new(credentials_database_path_in_dir(&dir))?;
    let g = [2; 32];
    let k = [3; 32];
    block_on_store(async {
        let pool = ns.connect().await?;
        let mut tx = pool.begin().await?;
        sqlx::query("PRAGMA application_id=0x504e5632")
            .execute(&mut *tx)
            .await?;
        sqlx::query(SCHEMA).execute(&mut *tx).await?;
        put(&mut tx, &k, &g, &Namespace::empty(&k, &g)?, true).await?;
        assert!(get(&mut tx, &[0; 32]).await.is_err());
        assert_eq!(get(&mut tx, &k).await?.0, g);
        tx.commit().await?;
        // A host cannot relabel the old authenticated payload as a new era.
        sqlx::query("UPDATE pnv_namespace SET generation=zeroblob(32)")
            .execute(&pool)
            .await?;
        let mut tx = pool.begin().await?;
        assert!(get(&mut tx, &k).await.is_err());
        tx.rollback().await?;
        sqlx::query("UPDATE pnv_namespace SET generation=?,payload=zeroblob(length(payload))")
            .bind(g.as_slice())
            .execute(&pool)
            .await?;
        Ok(())
    })?;
    assert!(ns.commit_reset([5; 32], &k).is_err());
    // An unexpected SQLite PIN table must never be accepted, not even when
    // the namespace itself has an otherwise valid MAC.
    block_on_store(async {
        let pool = ns.connect().await?;
        let mut tx = pool.begin().await?;
        put(&mut tx, &k, &g, &Namespace::empty(&k, &g)?, false).await?;
        sqlx::query("CREATE TABLE client_pin_state (state_id INTEGER)")
            .execute(&mut *tx)
            .await?;
        assert!(get(&mut tx, &k).await.is_err());
        tx.rollback().await?;
        Ok(())
    })?;
    drop(ns);
    fs::remove_dir_all(run)?;
    Ok(())
}
