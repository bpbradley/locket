//! Relative sources are relative to the working directory of the process,
//! wherever the configuration that names them lives.
//!
//! This file holds a single test because it changes the working directory
//! of its own process.
#![cfg(feature = "op")]

use clap::Parser;
use locket::cmd::{Cli, Command};
use locket::provider::{ProviderError, ReferenceParser, SecretReference, SecretsProvider};
use locket::secrets::SecretFileManager;
use secrecy::SecretString;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::Arc;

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

fn names(dir: &Path) -> BTreeMap<String, String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read_to_string(entry.path()).unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn relative_sources_resolve_against_the_working_directory() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let work = root.join("work");
    let elsewhere = root.join("elsewhere");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::write(work.join("key.pem"), "key").unwrap();
    std::fs::write(work.join("cert.pem"), "cert").unwrap();
    std::env::set_current_dir(&work).unwrap();

    let whole: BTreeMap<String, String> = [("key.pem", "key"), ("cert.pem", "cert")]
        .map(|(name, content)| (name.to_string(), content.to_string()))
        .into();
    let only_key: BTreeMap<String, String> = [("key.pem".to_string(), "key".to_string())].into();

    for (case, source, expected) in [
        ("dot", "@.", &whole),
        ("dot-slash", "@./", &whole),
        ("file", "@./key.pem", &only_key),
    ] {
        let out = root.join("out").join(case);
        let config = elsewhere.join(format!("{case}.toml"));
        std::fs::write(&config, format!("out = {out:?}\nsecrets = [{source:?}]\n")).unwrap();

        let cli = Cli::try_parse_from([
            "locket",
            "inject",
            "--provider",
            "op",
            "--op-token",
            "unused",
            "--config",
            &config.to_string_lossy(),
        ])
        .unwrap();
        let Command::Inject(args) = cli.cmd else {
            panic!("expected the inject subcommand");
        };
        let config: locket::cmd::InjectConfig = args.load().unwrap();

        SecretFileManager::new(config.manager, Arc::new(NoOpProvider))
            .unwrap()
            .inject_all()
            .await
            .unwrap();

        assert_eq!(&names(&out), expected, "{source}");
    }
}
