//! Custom parsers for configurations.

/// Overwrites the base vector with the top vector if the top vector is not empty.
pub fn vec_replace<T>(base: Vec<T>, top: Vec<T>) -> Vec<T> {
    if top.is_empty() { base } else { top }
}

/// Appends items from `top` to `base`, regardless of duplicates.
pub fn vec_extend<T>(mut base: Vec<T>, top: Vec<T>) -> Vec<T> {
    base.extend(top);
    base
}

/// Appends items from `top` to `base` if they are not already present in `base`.
pub fn vec_dedup<T: PartialEq>(mut base: Vec<T>, top: Vec<T>) -> Vec<T> {
    for item in top {
        if !base.contains(&item) {
            base.push(item);
        }
    }
    base
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_vec_replace() {
        let base = vec!["a", "b"];
        let top = vec!["c"];
        let empty: Vec<&str> = vec![];

        assert_eq!(vec_replace(base.clone(), top.clone()), vec!["c"]);
        assert_eq!(vec_replace(base.clone(), empty), vec!["a", "b"]);
    }

    #[test]
    fn test_vec_dedup() {
        let base = vec![1, 2, 3];
        let top = vec![3, 4, 5];

        let merged = vec_dedup(base, top);

        assert_eq!(merged, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn test_vec_dedup_base_duplicates() {
        // vec_dedup does NOT clean base. It only prevents adding *new* duplicates from top.
        let base = vec![1, 1, 2];
        let top = vec![2, 3];

        let merged = vec_dedup(base, top);
        assert_eq!(merged, vec![1, 1, 2, 3]);
    }
}
