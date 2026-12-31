mod parsing;
mod repr;

use super::*;
use serde::{Deserialize, Serialize};
use std::path::Path;

fn file(input: &str) -> FileSecret {
    input
        .parse()
        .unwrap_or_else(|e| panic!("'{input}' must parse: {e}"))
}

fn bound<D: Dest + fmt::Debug>(secret: &Secret<D>) -> (&D, &Source) {
    match secret.binding() {
        Binding::Bound { dst, src } => (dst, src),
        other => panic!("expected a bound binding, got {other:?}"),
    }
}

fn inline(text: &str) -> Source {
    Source::Inline(text.to_string())
}

fn disk(path: &str) -> Source {
    Source::Disk(path.parse().unwrap())
}
