//! Injection behavior, exercised end to end through [`SecretFileManager`]
//! with a mock provider and a temporary template tree.

mod links;
mod plan;
mod resolution;
mod routing;
mod watch;

use super::{InjectFailurePolicy, InjectionPlan, MemSize, SecretError, SecretFileManager};
use crate::events::{Changes, EventHandler, FsEvent};
use crate::path::AbsolutePath;
use crate::provider::ProviderError;
use crate::testing::{Fixture, MockProvider, tree};
use std::path::Path;
use std::sync::Arc;

/// A batch that says to look at `paths`.
fn touched<P: AsRef<Path>>(paths: impl IntoIterator<Item = P>) -> Changes {
    paths
        .into_iter()
        .map(|path| FsEvent::Changed(AbsolutePath::new(path)))
        .collect()
}

fn provider() -> Arc<MockProvider> {
    Arc::new(MockProvider::new([
        ("test:user", "admin"),
        ("test:pass", "hunter2"),
    ]))
}

async fn inject(
    fx: &Fixture,
    bindings: &[&str],
    provider: &Arc<MockProvider>,
) -> Result<(), SecretError> {
    SecretFileManager::new(fx.config(bindings), provider.clone())?
        .inject_all()
        .await
}

/// A fixture whose output root already holds a link that leads outside it.
fn redirected(link: &str) -> Fixture {
    let fx = Fixture::new();
    fx.template("app/config", "{{ test:pass }}");
    fx.write("outside/config", "original");
    std::fs::create_dir_all(fx.out()).unwrap();
    std::os::unix::fs::symlink(fx.root().join("outside"), fx.out().join(link)).unwrap();
    fx
}
