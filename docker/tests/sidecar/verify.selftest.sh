#!/bin/sh
# Proves that verify.sh accepts the expected tree and rejects the ways an
# isolation failure would show up.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT

build() {
    rm -rf "$root"/*
    for provider in 1password-connect 1password-cli bitwarden aio infisical openbao; do
        mkdir -p "$root/$provider/config"
        for file in config/many.txt config/secret.txt secret.txt my_secret my_other_secret; do
            echo value >"$root/$provider/$file"
        done
    done
    mkdir -p "$root/fanout-db" "$root/fanout-app" "$root/fanout-parent/db" "$root/fanout-parent/app"
    echo shared >"$root/fanout-db/db_pass"
    echo shared >"$root/fanout-app/db_pass"
    echo private >"$root/fanout-app/app_secret"
}

verify() {
    SECRETS_ROOT="$root" sh "$here/verify.sh" >/dev/null
}

# must_fail DESCRIPTION: the tree as it stands has to be rejected.
must_fail() {
    if verify; then
        echo "verify.sh accepted: $1"
        exit 1
    fi
}

build
verify || { echo "verify.sh rejected the expected tree"; exit 1; }

build
echo private >"$root/fanout-db/app_secret"
must_fail "the application's secret in the database mount"

build
echo other >"$root/fanout-db/db_pass"
must_fail "different values for the shared secret"

build
echo leaked >"$root/fanout-parent/secret.txt"
must_fail "an output beside the two mounts"

build
: >"$root/aio/my_secret"
must_fail "an empty output"

build
rm "$root/openbao/config/many.txt"
must_fail "a missing output"

echo "verify.sh rejects every broken tree"
