use agent_swarm_core::SwarmError;
use agent_swarm_memory::{
    CompletedTaskSummary, DEFAULT_PROPOSAL_TTL_MS, HashProjectionEmbedder, INLINE_KNOWLEDGE_LIMIT_BYTES, KnowledgeBase,
    KnowledgeContext, KnowledgeDocumentInput, KnowledgeMode, MemoryConsolidator, MemoryProposalRequest, MemoryScope,
    MemorySearchQuery, MemoryStore, ProposalStatus, SessionEntryInput, chunk_document,
};
use std::collections::BTreeMap;
use std::sync::Arc;

#[test]
fn inbox_workflow_secret_rejection_discard_and_14d_ttl_sweep() {
    let store = MemoryStore::open_in_memory().unwrap();
    let bad = MemoryProposalRequest {
        namespace: "team".into(),
        scope: MemoryScope::Workspace,
        key: "creds".into(),
        title: "Leaked key".into(),
        content: "sk-proj-canary0123456789abcdefghij".into(),
        tags: vec![],
        source_task_id: None,
        ttl_ms: None,
        valid_from_ms: None,
        valid_until_ms: None,
        embedding: None,
    };
    assert!(matches!(store.propose_memory(bad, 1_000), Err(SwarmError::InvalidRequest(_))));
    assert!(store.list_proposals(None, None).unwrap().is_empty());

    let p1 = store
        .propose_memory(
            MemoryProposalRequest {
                namespace: "team".into(),
                scope: MemoryScope::Workspace,
                key: "build-cmd".into(),
                title: "Workspace build command".into(),
                content: "Run cargo test --workspace --locked before merging.".into(),
                tags: vec!["ci".into()],
                source_task_id: Some("tsk_1".into()),
                ttl_ms: None,
                valid_from_ms: Some(1_000),
                valid_until_ms: None,
                embedding: Some(vec![1.0, 0.0, 0.0]),
            },
            1_000,
        )
        .unwrap();
    assert_eq!(p1.expires_at_ms, 1_000 + DEFAULT_PROPOSAL_TTL_MS);

    let p2 = store
        .propose_memory(
            MemoryProposalRequest {
                namespace: "team".into(),
                scope: MemoryScope::Workspace,
                key: "temp".into(),
                title: "Temp note".into(),
                content: "Temporary staging flag".into(),
                tags: vec![],
                source_task_id: None,
                ttl_ms: Some(500),
                valid_from_ms: None,
                valid_until_ms: None,
                embedding: None,
            },
            1_000,
        )
        .unwrap();

    let p3 = store
        .propose_memory(
            MemoryProposalRequest {
                namespace: "team".into(),
                scope: MemoryScope::Workspace,
                key: "discard-me".into(),
                title: "Discard".into(),
                content: "Obsolete note".into(),
                tags: vec![],
                source_task_id: None,
                ttl_ms: None,
                valid_from_ms: None,
                valid_until_ms: None,
                embedding: None,
            },
            1_000,
        )
        .unwrap();

    assert!(store.discard_proposal(&p3.proposal_id).unwrap());
    assert_eq!(store.sweep_expired(1_600).unwrap(), 1);
    assert!(store.accept_proposal(&p2.proposal_id, 1_600).is_err());

    let rec = store.accept_proposal(&p1.proposal_id, 2_000).unwrap();
    assert_eq!(rec.version, 1);
    assert_eq!(rec.valid_from_ms, 1_000);
    assert_eq!(store.list_proposals(Some("team"), Some(ProposalStatus::Accepted)).unwrap().len(), 1);
}

#[test]
fn bitemporal_versioning_dedup_and_hybrid_fts5_vector_search() {
    let dir = tempfile::tempdir().unwrap();
    let store = MemoryStore::open(dir.path().join("mem.db")).unwrap();

    let r1 = store
        .consolidate_session_entries(
            "repo",
            MemoryScope::Project,
            &[
                SessionEntryInput {
                    session_id: "s1".into(),
                    task_id: Some("t1".into()),
                    key: "db-engine".into(),
                    title: "Database Choice".into(),
                    content: "Use bundled SQLite FTS5 for local BM25 indexing.".into(),
                    tags: vec!["sqlite".into(), "fts5".into()],
                    embedding: Some(vec![0.9, 0.1, 0.0]),
                },
                SessionEntryInput {
                    session_id: "s1".into(),
                    task_id: Some("t2".into()),
                    key: "db-engine".into(),
                    title: "Database Choice".into(),
                    content: "Use bundled SQLite FTS5 for local BM25 indexing.".into(),
                    tags: vec!["sqlite".into()],
                    embedding: Some(vec![0.9, 0.1, 0.0]),
                },
                SessionEntryInput {
                    session_id: "s1".into(),
                    task_id: Some("t3".into()),
                    key: "bad".into(),
                    title: "Secret".into(),
                    content: "password=canary-bad-secret-012345".into(),
                    tags: vec![],
                    embedding: None,
                },
            ],
            10_000,
        )
        .unwrap();
    assert_eq!(r1.created, 1);
    assert_eq!(r1.deduplicated, 1);
    assert_eq!(r1.rejected_secrets, 1);

    let r2 = store
        .consolidate_session_entries(
            "repo",
            MemoryScope::Project,
            &[SessionEntryInput {
                session_id: "s2".into(),
                task_id: Some("t4".into()),
                key: "db-engine".into(),
                title: "Database Choice".into(),
                content: "Use bundled SQLite FTS5 with cosine vector hybrid scoring.".into(),
                tags: vec!["sqlite".into(), "vector".into()],
                embedding: Some(vec![0.1, 0.9, 0.0]),
            }],
            20_000,
        )
        .unwrap();
    assert_eq!(r2.updated, 1);

    let hist = store.history("repo", "db-engine").unwrap();
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0].valid_until_ms, Some(20_000));
    assert_eq!(hist[0].superseded_by.as_deref(), Some(hist[1].memory_id.as_str()));
    assert_eq!(hist[1].valid_until_ms, None);

    assert_eq!(store.get_active("repo", "db-engine", Some(15_000)).unwrap().unwrap().version, 1);
    assert_eq!(store.get_active("repo", "db-engine", None).unwrap().unwrap().version, 2);

    let hits = store
        .search(&MemorySearchQuery {
            namespace: Some("repo".into()),
            text: "hybrid vector scoring".into(),
            query_embedding: Some(vec![0.1, 0.9, 0.0]),
            as_of_ms: None,
            limit: 5,
            vector_weight: 0.4,
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].record.version, 2);
    assert!(hits[0].bm25_score > 0.0);
    assert!(hits[0].cosine_score.unwrap() > 0.99);
}

#[test]
fn knowledge_base_enforces_32k_inline_boundary_and_secret_guard() {
    let kb = KnowledgeBase::open_in_memory().unwrap();
    let exact_inline = "a".repeat(INLINE_KNOWLEDGE_LIMIT_BYTES);
    let rep = kb
        .ingest(
            KnowledgeDocumentInput {
                doc_id: "small".into(),
                namespace: "docs".into(),
                title: "Exact 32 KiB Guide".into(),
                content: exact_inline,
                metadata: BTreeMap::new(),
            },
            None,
            1_000,
        )
        .unwrap();
    assert_eq!(rep.mode, KnowledgeMode::Inline);
    let ctx = kb.retrieve_context("docs", "small", "anything", None, 3).unwrap();
    assert!(matches!(ctx, KnowledgeContext::Inline { byte_len, .. } if byte_len == INLINE_KNOWLEDGE_LIMIT_BYTES));

    let mut large = "General operational runbook paragraph.\n\n".repeat(900);
    large.push_str("\n\nBitemporal FTS5 compaction restores latency under 5ms for warm pools.\n\n");
    large.push_str(&"Trailing appendix notes.\n\n".repeat(200));
    assert!(large.len() > INLINE_KNOWLEDGE_LIMIT_BYTES);

    let large_rep = kb
        .ingest(
            KnowledgeDocumentInput {
                doc_id: "large".into(),
                namespace: "docs".into(),
                title: "Architecture Manual".into(),
                content: large,
                metadata: BTreeMap::new(),
            },
            None,
            2_000,
        )
        .unwrap();
    assert!(matches!(large_rep.mode, KnowledgeMode::Chunked { chunk_count } if chunk_count > 10));

    match kb.retrieve_context("docs", "large", "bitemporal FTS5 latency", None, 3).unwrap() {
        KnowledgeContext::Retrieved { passages, .. } => {
            assert!(!passages.is_empty());
            assert!(passages[0].text.contains("Bitemporal FTS5 compaction"));
        }
        KnowledgeContext::Inline { .. } => panic!("expected chunked retrieval for >32 KiB doc"),
    }

    // UTF-8 safety on chunking multibyte characters
    let utf8_doc = "héllo wörld — 🚀 ".repeat(50);
    assert!(chunk_document(&utf8_doc, 128, 16).len() > 2);

    // Fail-closed secret scan on knowledge docs
    let err = kb
        .ingest(
            KnowledgeDocumentInput {
                doc_id: "leak".into(),
                namespace: "docs".into(),
                title: "Bad doc".into(),
                content: "export key ghp_0123456789abcdefghij0123456789abcd".into(),
                metadata: BTreeMap::new(),
            },
            None,
            1_000,
        )
        .unwrap_err();
    assert!(matches!(err, SwarmError::InvalidRequest(_)));
}

#[tokio::test]
async fn consolidator_works_deterministically_and_with_hash_embedder() {
    let store = Arc::new(MemoryStore::open_in_memory().unwrap());
    let plain = MemoryConsolidator::new(store.clone());

    let tasks = vec![
        CompletedTaskSummary {
            task_id: "tsk_1".into(),
            session_id: "ses_1".into(),
            namespace: "ops".into(),
            key: Some("release-checklist".into()),
            title: "Release Checklist".into(),
            summary: "Run check_public_hygiene.sh and cargo clippy before tagging.".into(),
            tags: vec!["release".into()],
            completed_at_ms: 1_000,
        },
        CompletedTaskSummary {
            task_id: "tsk_2".into(),
            session_id: "ses_1".into(),
            namespace: "ops".into(),
            key: Some("leaked-token".into()),
            title: "Bad Summary".into(),
            summary: "Deployed with AKIA0123456789ABCDEF in logs".into(),
            tags: vec![],
            completed_at_ms: 1_100,
        },
    ];
    let rep = plain.consolidate_completed_tasks(&tasks, 2_000).await.unwrap();
    assert_eq!(rep.created, 1);
    assert_eq!(rep.rejected_secrets, 1);

    let embedder = Arc::new(HashProjectionEmbedder::new(64));
    let with_vec = MemoryConsolidator::new(store.clone()).with_embedder(embedder.clone());
    let rep2 = with_vec
        .consolidate_completed_tasks(
            &[CompletedTaskSummary {
                task_id: "tsk_3".into(),
                session_id: "ses_2".into(),
                namespace: "arch".into(),
                key: Some("worktree-guard".into()),
                title: "Dirty Worktree Guard".into(),
                summary: "Always inspect porcelain status before unlinking parallel worktree slots.".into(),
                tags: vec!["git".into()],
                completed_at_ms: 3_000,
            }],
            3_500,
        )
        .await
        .unwrap();
    assert_eq!(rep2.created, 1);

    let hits = store
        .search(&MemorySearchQuery {
            namespace: Some("arch".into()),
            text: "worktree guard".into(),
            query_embedding: Some(embedder.embed_one("porcelain status parallel worktree slots")),
            as_of_ms: None,
            limit: 5,
            vector_weight: 0.5,
        })
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert!(hits[0].cosine_score.unwrap() > 0.5);
}

#[cfg(unix)]
#[test]
fn sqlite_open_creates_0600_files_tightens_existing_and_rejects_symlinks() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("nested").join("mem.db");
    let _store = MemoryStore::open(&db_path).unwrap();
    assert_eq!(std::fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(std::fs::metadata(db_path.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
    for suffix in ["-wal", "-shm"] {
        let sidecar = format!("{}{suffix}", db_path.display());
        if let Ok(meta) = std::fs::symlink_metadata(&sidecar) {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600, "sidecar {sidecar} must be 0600");
        }
    }

    // Existing overly permissive DB file must be tightened to 0600.
    let kb_path = dir.path().join("kb.db");
    std::fs::write(&kb_path, b"").unwrap();
    std::fs::set_permissions(&kb_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let _kb = KnowledgeBase::open(&kb_path).unwrap();
    assert_eq!(std::fs::metadata(&kb_path).unwrap().permissions().mode() & 0o777, 0o600);

    // Symlinked DB path must fail closed via O_NOFOLLOW.
    let target = dir.path().join("real.db");
    std::fs::write(&target, b"").unwrap();
    let link_db = dir.path().join("link.db");
    std::os::unix::fs::symlink(&target, &link_db).unwrap();
    assert!(MemoryStore::open(&link_db).is_err(), "symlinked DB path must be rejected");
    assert!(KnowledgeBase::open(&link_db).is_err(), "symlinked KB path must be rejected");

    // Symlinked -wal sidecar must fail closed instead of ignoring permission errors.
    let bad_wal_db = dir.path().join("bad_wal.db");
    let decoy = dir.path().join("decoy.txt");
    std::fs::write(&decoy, b"decoy").unwrap();
    std::os::unix::fs::symlink(&decoy, dir.path().join("bad_wal.db-wal")).unwrap();
    assert!(MemoryStore::open(&bad_wal_db).is_err(), "symlinked -wal sidecar must fail closed");
}
