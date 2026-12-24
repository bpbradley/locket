[Return to Index](./CONFIGURATION.md)

> [!TIP]
> All configuration options can be set via command line arguments OR environment variables. CLI arguments take precedence.

## `locket inject`

Inject secrets from secret references into files and directories.

Example:

```sh
locket inject --provider op --op-token file:/path/to/token \
    --out /run/secrets/locket \
    --secret "db_pass={{ op://vault/db/password }}" \
    --secret "db/db_pass={{ op://vault/db/password }}" \
    --secret auth_key=@key.pem \
    --secret @/path/to/secrets.yaml \
    --secret /run/secrets/locket/mapped/=@./tpl/
```

With `--out /run/secrets/locket`, this writes:

- `db_pass` and `db/db_pass` from inline templates
- `auth_key` from the template file `key.pem`
- `secrets.yaml`, named after its template file
- every template under `./tpl/` into `mapped/`

### Options

| Command | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | `LOCKET_CONFIG` |  | Path to configuration files<br><br>Can be specified multiple times to layer multiple files. Each file is loaded in the order specified, with later files overriding earlier ones. |
| `--status-file` | `LOCKET_STATUS_FILE` |  | Status file path used for healthchecks.<br><br>The file is created once the injection at startup has finished, and it is removed again at the next start before anything else happens. It does not reflect changes applied later in watch mode. Under the `ignore` policy it is created even if some secrets failed.<br><br>Only a status file is ever replaced or removed. If anything else is at the path, it is left as it is and the start fails.<br><br>If not provided, no status file is created.<br><br>**Docker Default:** `/dev/shm/locket/ready` |
| `--secrets` | `LOCKET_SECRETS` |  | Secret bindings in the form `[DEST=]SOURCE`<br><br>Additional secrets specified generally as DEST=SOURCE. SOURCE is inline template text, or `@path` for a file or directory on disk. DEST is a path relative to `--out`, or an absolute path. A trailing `/` marks a directory destination. Omitting DEST derives it from the source file name.<br><br>Repeat the flag for multiple bindings.<br><br>Example:<br><br>```sh --secret "db_password={{ op://.. }}" --secret "db/db_password={{ op://.. }}" --secret auth_key=@/templates/key.pem --secret /run/secrets/app/=@/templates/app/ --secret @/templates/secrets.yaml ``` |
| `--user` | `LOCKET_FILE_OWNER` |  | Owner of the file/dir<br><br>Defaults to the running user/group. The running user must have write permissions on the directory to change the owner. |
| `--mode` | `LOCKET_INJECT_MODE` | `one-shot` | Mode of operation <br><br> **Choices:**<br>- `one-shot`: **Default** Materialize all secrets once and exit<br>- `watch`: **Docker Default** Watch for changes on templates and reinject<br>- `park`: Inject once and then park to keep the process alive |
| `--out` | `DEFAULT_SECRET_DIR` | `/run/secrets/locket` | Directory where secret values (literals) are materialized |
| `--inject-failure-policy` | `INJECT_POLICY` | `passthrough` | Policy for handling injection failures <br><br> **Choices:**<br>- `error`: Failures are treated as errors and will abort the process<br>- `passthrough`: If the provider cannot resolve a secret, write its source to the destination unresolved. Any other failure is an error<br>- `ignore`: On failure, ignore the secret and log a warning |
| `--max-file-size` | `MAX_FILE_SIZE` | `10M` | Maximum allowable size for a template file. Files larger than this will be rejected.<br><br>Supports human-friendly suffixes like K, M, G (e.g. 10M = 10 Megabytes). |
| `--file-mode` | `LOCKET_FILE_MODE` | `0600` | File permission mode |
| `--dir-mode` | `LOCKET_DIR_MODE` | `0700` | Directory permission mode |
| `--debounce` | `WATCH_DEBOUNCE` | `500ms` | Debounce duration for filesystem events in watch mode.<br><br>Events occurring within this duration will be coalesced into a single update so as to not overwhelm the secrets manager with rapid successive updates from filesystem noise.<br><br>Handles human-readable strings like "100ms", "2s", etc. Unitless numbers are interpreted as milliseconds. |
| `--log-format` | `LOCKET_LOG_FORMAT` | `text` | Log format <br><br> **Choices:**<br>- `text`: Plain text log format<br>- `json`: JSON log format<br>- `compose`: Special format for Docker Compose Provider specification |
| `--log-level` | `LOCKET_LOG_LEVEL` | `info` | Log level <br><br> **Choices:**<br>- `trace`<br>- `debug`<br>- `info`<br>- `warn`<br>- `error` |
### Provider Configuration

| Command | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--provider` | `SECRETS_PROVIDER` |  | Secrets provider backend to use <br><br> **Choices:**<br>- `op`: 1Password Service Account<br>- `op-connect`: 1Password Connect Provider<br>- `bws`: Bitwarden Secrets Provider<br>- `infisical`: Infisical Secrets Provider<br>- `bao`: OpenBao / HashiCorp Vault Provider |
### 1Password (op)

| Command | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--op-token` | `OP_SERVICE_ACCOUNT_TOKEN` |  | 1Password Service Account Token<br><br>Either provide the token directly or via a file with `file:` prefix |
| `--op-bridge` | `LOCKET_OP_BRIDGE` |  | Optional: Path to the locket-op-bridge binary<br><br>Overrides automatic discovery, which prefers a bridge embedded in this binary and otherwise expects `locket-op-bridge` next to the locket executable. PATH is never searched. |
### 1Password Connect

| Command | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--connect-host` | `OP_CONNECT_HOST` |  | 1Password Connect Host HTTP(S) URL |
| `--connect-token` | `OP_CONNECT_TOKEN` |  | 1Password Connect Token<br><br>Either provide the token directly or via a file with `file:` prefix |
| `--connect-max-concurrent` | `OP_CONNECT_MAX_CONCURRENT` | `20` | Maximum allowed concurrent requests to Connect API |
### Bitwarden Secrets Provider

| Command | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--bws-token` | `BWS_MACHINE_TOKEN` |  | Bitwarden Machine Token<br><br>Either provide the token directly or via a file with `file:` prefix |
| `--bws-api-url` | `BWS_API_URL` | `https://api.bitwarden.com` | Bitwarden API URL |
| `--bws-identity-url` | `BWS_IDENTITY_URL` | `https://identity.bitwarden.com` | Bitwarden Identity URL |
| `--bws-max-concurrent` | `BWS_MAX_CONCURRENT` | `20` | Maximum number of concurrent requests to Bitwarden Secrets Manager |
| `--bws-user-agent` | `BWS_USER_AGENT` | `locket` | BWS User Agent |
### Infisical Secrets Provider

| Command | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--infisical-client-secret` | `INFISICAL_CLIENT_SECRET` |  | The client secret for Universal Auth to authenticate with Infisical.<br><br>Either provide the token directly or via a file with `file:` prefix |
| `--infisical-client-id` | `INFISICAL_CLIENT_ID` |  | The client ID for Universal Auth to authenticate with Infisical |
| `--infisical-default-environment` | `INFISICAL_DEFAULT_ENVIRONMENT` |  | The default environment slug to use when one is not specified |
| `--infisical-default-project-id` | `INFISICAL_DEFAULT_PROJECT_ID` |  | The default project ID to use when one is not specified |
| `--infisical-url` | `INFISICAL_URL` | `https://us.infisical.com` | The URL of the Infisical instance to connect to |
| `--infisical-default-path` | `INFISICAL_DEFAULT_PATH` | `/` | The default path to use when one is not specified |
| `--infisical-default-secret-type` | `INFISICAL_DEFAULT_SECRET_TYPE` | `shared` | The default secret type to use when one is not specified <br><br> **Choices:**<br>- `shared`<br>- `personal` |
| `--infisical-max-concurrent` | `INFISICAL_MAX_CONCURRENT` | `20` | Maximum allowed concurrent requests to Infisical API |
### OpenBao / Vault Provider

| Command | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--bao-url` | `BAO_URL` |  | OpenBao / Vault server URL |
| `--bao-namespace` | `BAO_NAMESPACE` |  | OpenBao / Vault namespace (Enterprise/OpenBao Namespaces feature) |
| `--bao-role-id` | `BAO_ROLE_ID` |  | AppRole Role ID |
| `--bao-secret-id` | `BAO_SECRET_ID` |  | AppRole Secret ID<br><br>Either provide the value directly or via a file with `file:` prefix |
| `--bao-auth-mount` | `BAO_AUTH_MOUNT` | `approle` | Auth mount path where the AppRole auth method is enabled |
| `--bao-max-concurrent` | `BAO_MAX_CONCURRENT` | `20` | Maximum allowed concurrent requests to the OpenBao/Vault API |

## TOML Reference

> [!TIP]
> Settings can be provided via config.toml as well, using the --config option.
> Provided is the reference configuration in TOML format

```toml
# Mode of operation
mode = "one-shot"

# Status file path used for healthchecks
# status-file = ...

# Secret bindings in the form `[DEST=]SOURCE`
#
# TOML syntax supports string list, table, or structured forms:
# List form (CLI syntax):
# secrets = ["db_password={{..}}", "app/=@/templates/app/"]
#
# Table form:
# [secrets]
# db_password = "{{..}}"
# "db/db_password" = "{{..}}"
#
# Structured form:
# [[secrets]]
# dst = "db/db_password"
# template = "{{..}}"
#
# [[secrets]]
# dst = "/run/secrets/app/"
# file = "/templates/app"
#
secrets = []

# Directory where secret values (literals) are materialized
out = "/run/secrets/locket"

# Policy for handling injection failures
inject-failure-policy = "passthrough"

# Maximum allowable size for a template file. Files larger than this will be rejected
max-file-size = "10M"

# File permission mode
file-mode = "0600"

# Directory permission mode
dir-mode = "0700"

# Owner of the file/dir
# user = ...

# Debounce duration for filesystem events in watch mode
debounce = "500ms"

# Log format
log-format = "text"

# Log level
log-level = "info"

# Secrets provider backend to use
# provider = ...

# 1Password Service Account Token
# op-token = ...

# Optional: Path to the locket-op-bridge binary
# op-bridge = ...

# 1Password Connect Host HTTP(S) URL
# connect-host = ...

# 1Password Connect Token
# connect-token = ...

# Maximum allowed concurrent requests to Connect API
connect-max-concurrent = 20

# Bitwarden API URL
bws-api-url = "https://api.bitwarden.com/"

# Bitwarden Identity URL
bws-identity-url = "https://identity.bitwarden.com/"

# Maximum number of concurrent requests to Bitwarden Secrets Manager
bws-max-concurrent = 20

# BWS User Agent
bws-user-agent = "locket"

# Bitwarden Machine Token
# bws-token = ...

# The URL of the Infisical instance to connect to
infisical-url = "https://us.infisical.com/"

# The client secret for Universal Auth to authenticate with Infisical
# infisical-client-secret = ...

# The client ID for Universal Auth to authenticate with Infisical
# infisical-client-id = ...

# The default environment slug to use when one is not specified
# infisical-default-environment = ...

# The default project ID to use when one is not specified
# infisical-default-project-id = ...

# The default path to use when one is not specified
infisical-default-path = "/"

# The default secret type to use when one is not specified
infisical-default-secret-type = "shared"

# Maximum allowed concurrent requests to Infisical API
infisical-max-concurrent = 20

# OpenBao / Vault server URL
# bao-url = ...

# OpenBao / Vault namespace (Enterprise/OpenBao Namespaces feature)
# bao-namespace = ...

# Auth mount path where the AppRole auth method is enabled
bao-auth-mount = "approle"

# AppRole Role ID
# bao-role-id = ...

# AppRole Secret ID
# bao-secret-id = ...

# Maximum allowed concurrent requests to the OpenBao/Vault API
bao-max-concurrent = 20

```
