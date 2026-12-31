use locket::binding::FileSecret;
use locket::path::AbsolutePath;
use locket::provider::{ProviderError, ReferenceParser, SecretReference, SecretsProvider};
use locket::secrets::{SecretError, SecretFileManager, SecretManagerConfig};
use secrecy::SecretString;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tempfile::tempdir;

struct NoOpProvider;

impl ReferenceParser for NoOpProvider {
    fn parse(&self, _raw: &str) -> Option<SecretReference> {
        None
    }
}

#[async_trait::async_trait]
impl SecretsProvider for NoOpProvider {
    async fn fetch_map(
        &self,
        _references: &[SecretReference],
    ) -> Result<HashMap<SecretReference, SecretString>, ProviderError> {
        Ok(HashMap::new())
    }
}

fn file_binding(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> FileSecret {
    format!("{}=@{}", dst.as_ref().display(), src.as_ref().display())
        .parse()
        .expect("binding must parse")
}

fn dir_binding(src: impl AsRef<Path>, dst: impl AsRef<Path>) -> FileSecret {
    format!("{}/=@{}/", dst.as_ref().display(), src.as_ref().display())
        .parse()
        .expect("binding must parse")
}

#[test]
fn collisions_structure_conflict() {
    let tmp = tempfile::tempdir().unwrap();

    // Create distinct source directories so we don't conflict on the input side
    let src_a = tmp.path().join("src_a");
    let src_b = tmp.path().join("src_b");
    let output = tmp.path().join("out");

    std::fs::create_dir_all(&src_a).unwrap();
    std::fs::create_dir_all(&src_b).unwrap();

    // Materializes at "/out/config" (File `config`)
    let blocker_src = src_a.join("config");
    std::fs::write(&blocker_src, "I am a file").unwrap();

    // Materializes at "/out/config/nested" (Ambiguous directory `config`)
    let blocked_src = src_b.join("nested");
    std::fs::write(&blocked_src, "I am inside a dir").unwrap();

    let config = SecretManagerConfig {
        secrets: vec![
            file_binding(&blocker_src, output.join("config")),
            file_binding(&blocked_src, output.join("config/nested")),
        ],
        ..Default::default()
    };

    let secrets = SecretFileManager::new(config, Arc::new(NoOpProvider));

    assert!(secrets.is_err(), "Should detect structure conflict");
    assert!(matches!(
        secrets,
        Err(SecretError::StructureConflict { .. })
    ));
}

#[test]
fn collisions_on_output_dst() {
    let tmp = tempfile::tempdir().unwrap();
    let src_dir = tmp.path().join("src");
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&src_dir).unwrap();

    let file_src = src_dir.join("dup");
    std::fs::write(&file_src, "x").unwrap();

    // An anonymous directory source maps into `out`, where the inline
    // binding `dup` also materializes
    let anonymous_dir: FileSecret = format!("@{}/", src_dir.display()).parse().unwrap();

    let config = SecretManagerConfig {
        out: AbsolutePath::new(&out_dir),
        secrets: vec![anonymous_dir, "dup=y".parse().unwrap()],
        ..Default::default()
    };

    let manager = SecretFileManager::new(config, Arc::new(NoOpProvider));

    assert!(manager.is_err());

    assert!(matches!(manager, Err(SecretError::Collision { .. })));
}

#[test]
fn validate_fails_loop_dst_inside_src() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("templates");
    let dst = src.join("nested_out");

    std::fs::create_dir_all(&src).unwrap();

    let config = SecretManagerConfig {
        secrets: vec![dir_binding(&src, &dst)],
        ..Default::default()
    };

    let manager = SecretFileManager::new(config, Arc::new(NoOpProvider));
    assert!(matches!(
        manager,
        Err(SecretError::Loop { src: s, dst: d }) if s == src && d == dst
    ));
}

#[test]
fn validate_fails_destructive() {
    let tmp = tempdir().unwrap();
    let dst = tmp.path().join("out");
    let src = dst.join("templates");

    std::fs::create_dir_all(&src).unwrap();

    let config = SecretManagerConfig {
        secrets: vec![dir_binding(&src, &dst)],
        ..Default::default()
    };

    let manager = SecretFileManager::new(config, Arc::new(NoOpProvider));
    assert!(matches!(
        manager,
        Err(SecretError::Destructive { src: s, dst: d }) if s == src && d == dst
    ));
}

#[test]
fn validate_fails_value_dir_loop() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("templates");
    std::fs::create_dir_all(&src).unwrap();

    let dst = tmp.path().join("safe_out");
    let bad_value_dir = src.join("values");

    let config = SecretManagerConfig {
        secrets: vec![dir_binding(&src, &dst)],
        out: AbsolutePath::new(&bad_value_dir),
        ..Default::default()
    };

    let manager = SecretFileManager::new(config, Arc::new(NoOpProvider));

    assert!(matches!(
        manager,
        Err(SecretError::Loop { src: s, dst: d }) if s == src && d == bad_value_dir
    ));
}

#[test]
fn validate_succeeds_valid_config() {
    let tmp = tempdir().unwrap();
    let src = tmp.path().join("templates");
    let dst = tmp.path().join("out");

    std::fs::create_dir_all(&src).unwrap();

    let config = SecretManagerConfig {
        secrets: vec![dir_binding(&src, &dst)],
        ..Default::default()
    };
    let manager = SecretFileManager::new(config, Arc::new(NoOpProvider));

    assert!(manager.is_ok());
}
