// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

use zyri::ResolverDesired;

use super::{
    OriginalResolver, RESOLVER_MARKER, ResolverFile, ResolverSnapshot,
    read_original_state,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir()
            .join(format!("zyri-resolver-{}-{sequence}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("create test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("set directory permissions");
        Self(path)
    }

    fn path(&self) -> PathBuf {
        self.0.join("resolv.conf")
    }

    fn state(&self) -> PathBuf {
        self.0.join("state")
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn snapshot() -> ResolverSnapshot {
    ResolverSnapshot {
        servers: vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
            IpAddr::V6("2001:db8::53".parse().expect("IPv6 server")),
        ],
        search_domains: vec![
            "example.test".to_owned(),
            "corp.example.test".to_owned(),
        ],
        options: vec!["ndots:2".to_owned(), "timeout:1".to_owned()],
    }
}

#[test]
fn render_matches_selected_state_and_truncates_search_list() {
    let mut snapshot = snapshot();
    snapshot.search_domains = (0..8)
        .map(|index| format!("domain{index}.example.test"))
        .collect();
    let rendered = snapshot.render();
    assert!(rendered.starts_with(RESOLVER_MARKER));
    assert!(rendered.contains("nameserver 192.0.2.53\n"));
    assert!(rendered.contains("nameserver 2001:db8::53\n"));
    assert_eq!(rendered.matches("domain").count(), 6);
    assert!(rendered.contains("options ndots:2 timeout:1\n"));
}

#[test]
fn snapshot_merges_static_and_dynamic_sources_without_duplicates() {
    let mut facts = zyri::ResolverFacts::default();
    let mut profile = zyri::ResolverProfileFacts {
        profile: "lan".to_owned(),
        link: None,
        servers: Vec::new(),
        search_domains: Vec::new(),
    };
    profile.servers.push(zyri::ResolverServer {
        address: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 53)),
        source: zyri::ResolverSource::Dhcp4,
        expires_at_unix_ms: u64::MAX,
    });
    profile.search_domains.push(zyri::ResolverSearchDomain {
        domain: "Example.Test".to_owned(),
        source: zyri::ResolverSource::Dhcp4,
        expires_at_unix_ms: u64::MAX,
    });
    facts.profiles.push(profile);
    let desired = ResolverDesired {
        servers: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))],
        search_domains: vec!["example.test".to_owned()],
        options: Vec::new(),
    };
    let snapshot = ResolverSnapshot::build(&desired, &facts, &[]);
    assert_eq!(snapshot.servers.len(), 2);
    assert_eq!(snapshot.search_domains, ["example.test"]);
}

#[test]
fn dynamic_invalid_search_domains_are_dropped() {
    let mut facts = zyri::ResolverFacts::default();
    facts.profiles.push(zyri::ResolverProfileFacts {
        profile: "lan".to_owned(),
        link: None,
        servers: Vec::new(),
        search_domains: vec![
            zyri::ResolverSearchDomain {
                domain: "bad domain\nnameserver 6.6.6.6".to_owned(),
                source: zyri::ResolverSource::Dhcp4,
                expires_at_unix_ms: u64::MAX,
            },
            zyri::ResolverSearchDomain {
                domain: "Good.Example.Test".to_owned(),
                source: zyri::ResolverSource::Dhcp4,
                expires_at_unix_ms: u64::MAX,
            },
        ],
    });
    let snapshot =
        ResolverSnapshot::build(&ResolverDesired::default(), &facts, &[]);
    assert_eq!(snapshot.search_domains, ["good.example.test"]);
    assert!(!snapshot.render().contains("6.6.6.6"));
}

#[test]
fn render_revalidates_directly_constructed_snapshots() {
    let snapshot = ResolverSnapshot {
        servers: Vec::new(),
        search_domains: vec!["bad domain".to_owned(), "Good.Test.".to_owned()],
        options: vec!["ndots:2".to_owned(), "bad option".to_owned()],
    };
    let rendered = snapshot.render();
    assert!(!rendered.contains("bad domain"));
    assert!(!rendered.contains("bad option"));
    assert!(rendered.contains("search good.test\n"));
    assert!(rendered.contains("options ndots:2\n"));
}

#[test]
fn cache_bind_is_prepended_to_upstream_servers() {
    let desired = ResolverDesired {
        servers: vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53))],
        search_domains: Vec::new(),
        options: Vec::new(),
    };
    let snapshot = ResolverSnapshot::build(
        &desired,
        &zyri::ResolverFacts::default(),
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    assert_eq!(
        snapshot.servers,
        [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)),
        ]
    );
    assert_eq!(
        snapshot
            .servers
            .iter()
            .filter(|server| **server == IpAddr::V4(Ipv4Addr::LOCALHOST))
            .count(),
        1,
        "duplicate cache bind address must be removed"
    );
}

#[test]
fn symlink_is_replaced_and_restored() {
    let directory = TestDirectory::new();
    let path = directory.path();
    let target = directory.0.join("original-resolv.conf");
    fs::write(&target, "nameserver 203.0.113.53\n").expect("write target");
    symlink(&target, &path).expect("create symlink");

    let resolver = ResolverFile::new(path.clone(), &directory.state());
    assert!(resolver.apply(&snapshot()).expect("apply resolver"));
    assert!(path.is_file());
    assert!(!path.is_symlink());
    let metadata = fs::symlink_metadata(&path).expect("resolver metadata");
    assert_eq!(metadata.permissions().mode() & 0o777, 0o644);

    resolver.restore().expect("restore resolver");
    assert!(path.is_symlink());
    assert_eq!(fs::read_link(&path).expect("restored target"), target);
    resolver.restore().expect("idempotent restore");
    assert!(path.is_symlink());
    assert!(!resolver.has_saved_original());
}

#[test]
fn original_file_is_restored_and_foreign_replacement_is_refused() {
    let directory = TestDirectory::new();
    let path = directory.path();
    fs::write(&path, "nameserver 203.0.113.53\n").expect("write original");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))
        .expect("original permissions");

    let resolver = ResolverFile::new(path.clone(), &directory.state());
    resolver.apply(&snapshot()).expect("apply resolver");
    // A foreign writer replaced our file.
    fs::write(&path, "nameserver 198.51.100.53\n")
        .expect("foreign replacement");
    resolver
        .restore()
        .expect_err("foreign file must not be overwritten");

    fs::write(&path, format!("{RESOLVER_MARKER}\n")).expect("restore marker");
    resolver.restore().expect("restore original");
    assert_eq!(
        fs::read_to_string(&path).expect("read restored"),
        "nameserver 203.0.113.53\n"
    );
    assert_eq!(
        fs::symlink_metadata(&path)
            .expect("restored metadata")
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}

#[test]
fn absent_original_removes_only_owned_file() {
    let directory = TestDirectory::new();
    let path = directory.path();
    let resolver = ResolverFile::new(path.clone(), &directory.state());
    resolver.apply(&snapshot()).expect("apply resolver");
    resolver.restore().expect("restore absent");
    assert!(!path.exists());

    fs::write(&path, "foreign\n").expect("foreign file");
    resolver.restore().expect("inactive restore is a no-op");
    assert_eq!(
        fs::read_to_string(&path).expect("foreign content"),
        "foreign\n"
    );
}

#[test]
fn original_state_round_trips_all_variants() {
    let directory = TestDirectory::new();
    let state = directory.state();
    fs::create_dir(&state).expect("state directory");
    let backup = state.join("resolver-original.yml");
    for original in [
        OriginalResolver::Absent,
        OriginalResolver::Symlink {
            target: PathBuf::from("/run/resolv.conf"),
        },
        OriginalResolver::File {
            mode: 0o644,
            content: b"nameserver 192.0.2.53\n".to_vec(),
        },
    ] {
        super::write_original_state(&backup, &original)
            .expect("write original state");
        let resolver = ResolverFile::new(directory.path(), &state);
        assert_eq!(
            resolver.load_original().expect("load state"),
            Some(original)
        );
    }
}

#[test]
fn resolver_path_directory_is_rejected() {
    let directory = TestDirectory::new();
    let path = directory.path();
    fs::create_dir(&path).expect("resolver directory");
    let resolver = ResolverFile::new(path.clone(), &directory.state());
    let error = resolver
        .apply(&snapshot())
        .expect_err("directory resolver path");
    assert_eq!(error.code(), zyri::ErrorCode::PermissionDenied);
    assert!(path.is_dir());
}

#[test]
fn non_directory_parent_is_rejected() {
    let directory = TestDirectory::new();
    let parent = directory.0.join("not-a-directory");
    fs::write(&parent, "file").expect("parent file");
    let resolver =
        ResolverFile::new(parent.join("resolv.conf"), &directory.state());
    let error = resolver
        .apply(&snapshot())
        .expect_err("non-directory parent");
    assert!(error.message().contains("resolver"));
}

#[test]
fn read_original_state_rejects_directories() {
    let directory = TestDirectory::new();
    let subdirectory = directory.0.join("subdir");
    fs::create_dir(&subdirectory).expect("subdirectory");
    read_original_state(&subdirectory).expect_err("directory must be rejected");
}

#[test]
fn checkpoint_restores_previous_resolver_states() {
    let directory = TestDirectory::new();
    let path = directory.path();
    let resolver = ResolverFile::new(path.clone(), &directory.state());

    let checkpoint = resolver.checkpoint().expect("absent checkpoint");
    resolver.apply(&snapshot()).expect("apply resolver");
    resolver
        .restore_checkpoint(checkpoint)
        .expect("restore absent checkpoint");
    assert!(!path.exists());
    assert!(!resolver.has_saved_original());

    let original = snapshot();
    resolver.apply(&original).expect("apply original snapshot");
    let checkpoint = resolver.checkpoint().expect("managed checkpoint");
    let mut changed = snapshot();
    changed.options = vec!["rotate".to_owned()];
    resolver.apply(&changed).expect("apply changed snapshot");
    resolver
        .restore_checkpoint(checkpoint)
        .expect("restore managed checkpoint");
    assert_eq!(
        fs::read_to_string(&path).expect("read resolver"),
        original.render()
    );
    assert!(resolver.is_managed());
    assert!(resolver.has_saved_original());
    resolver.restore().expect("restore pre-takeover state");
    assert!(!path.exists());
}
