#!/bin/sh
# Checks what every sidecar published against the exact set of files it is
# expected to publish.

set -u

ROOT="${SECRETS_ROOT:-/out}"
failures=0

fail() {
    echo "FAIL: $*"
    failures=$((failures + 1))
}

# expect_files DIR [FILE...]
# DIR holds exactly the listed files, and none of them is empty.
expect_files() {
    dir="$ROOT/$1"
    shift
    if [ ! -d "$dir" ]; then
        fail "$dir is missing"
        return
    fi

    expected=$(printf '%s\n' "$@" | sort)
    actual=$(cd "$dir" && find . ! -type d | sed 's|^\./||' | sort)
    if [ "$actual" != "$expected" ]; then
        fail "$dir holds [$(echo $actual)], expected [$(echo $expected)]"
    fi

    for file in "$@"; do
        [ -s "$dir/$file" ] || fail "$dir/$file is missing or empty"
    done
}

# expect_same FILE FILE
# Both files exist and hold the same value.
expect_same() {
    cmp -s "$ROOT/$1" "$ROOT/$2" || fail "$1 and $2 differ"
}

# Every provider image publishes a directory route, a file route and one
# reference written twice: bare and inside a template.
for provider in 1password-connect 1password-cli bitwarden aio infisical openbao; do
    expect_files "$provider" \
        config/many.txt config/secret.txt secret.txt my_secret my_other_secret
    expect_same "$provider/my_secret" "$provider/my_other_secret"
done

# Two services share one value and nothing else. The database mount must
# not see what only the application is given, and nothing may be written
# beside the two mounts.
expect_files fanout-db db_pass
expect_files fanout-app db_pass app_secret
expect_same fanout-db/db_pass fanout-app/db_pass
expect_files fanout-parent

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed"
    exit 1
fi
echo "all sidecar outputs are as expected"
