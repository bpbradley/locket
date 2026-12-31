[Return to Index](./CONFIGURATION.md)

# Secret Bindings

Every secret in locket is configured as a **binding** of the form `DEST=SOURCE`, or `@path` when the destination can be derived from a file or directory on disk.

The left side is always where the secret goes. The right side is where its content comes from. A leading `@` implies a path on disk rather than inline text.

A source can be:

- Inline template text (`{{ op://... }}`)
- A file on disk containing secret templates (`@/path/to/file.yaml`)
- A directory on disk containing template files (`@/path/to/dir/`, file destinations only)

## File destinations (`inject`, `exec`, `volume`)

Relative destinations are placed inside `--out` (shown as `$out` below, default `/run/secrets/locket` on Linux).

| Binding | Result |
| :--- | :--- |
| `db_pass={{ op://.. }}` | `$out/db_pass` |
| `db/db_pass={{ op://.. }}` | `$out/db/db_pass`, parent directories created |
| `/abs/path/key={{ op://.. }}` | exact file at `/abs/path/key` |
| `auth_key=@/tpl/key.pem` | `$out/auth_key`, read from disk |
| `certs/=@/tpl/key.pem` | `$out/certs/key.pem` (file placed inside directory, keeps its name) |
| `app/=@/tpl/app/` | directory tree written under `$out/app/` |
| `/run/secrets/app/=@/tpl/app/` | directory tree written under `/run/secrets/app/` |
| `@/tpl/secrets.yaml` | `$out/secrets.yaml` (name taken from file) |
| `@/tpl/` | directory tree written under `$out/` |

Rules:

1. A trailing `/` on the destination means a directory. A directory source always fills a directory, with or without the `/`.
2. An inline template needs a file name, so its destination cannot be a directory.
3. Files and directories on disk must exist when secrets are first injected.
4. Relative destinations always stay inside `$out` and cannot contain `..`.
5. A source can be bound to more than one destination. If a file or subdirectory of a bound directory has its own binding, it goes only where that binding says.
6. Two different bindings cannot write the same file. That is an error.

## Environment destinations (`exec`, `compose`)

The destination is an environment variable name. Set these with `--env`, `LOCKET_ENV`, or `env` in TOML. Directory sources are not supported here.

| Binding | Result |
| :--- | :--- |
| `TOKEN={{ op://.. }}` | variable set from a resolved template |
| `KEY=@/path/key.pem` | variable set to the resolved contents of the file |
| `@/path/.env` | dotenv file: each entry becomes an environment variable |

`--env-file /path/.env` also reads a dotenv file.

When a variable is set more than once:

1. Named bindings (`KEY=...`) win over dotenv files given as `@/path/.env`, which win over `--env-file` files.
2. Within each of these, flags and environment variables win over configuration files, and later entries win over earlier ones.

## Examples

### CLI

Repeat the flag for multiple bindings:

```sh
locket inject --secret "db/db_pass={{ op://.. }}" --secret "app/=@/tpl/app/"
```

### Environment variable

Use one binding per line. A template that spans several lines needs the flag or a TOML file. If the flag is also given, it replaces the whole variable.

```yaml
environment:
  LOCKET_SECRETS: |-
    db/db_pass={{ op://.. }}
    app/=@/tpl/app/
```

### TOML

List form accepts binding strings, structured entries, or a mix of both:

```toml
secrets = [
    "db/db_pass={{ op://.. }}",
    { dst = "app/", file = "/tpl/app" },
]
```

Table form maps destinations directly to sources:

```toml
[secrets]
db_pass = "{{ op://.. }}"
"db/db_pass" = "{{ op://.. }}"
"certs/" = "@/tpl/cert.pem"
```

A structured entry takes `dst` and either `template` (inline text) or `file` (a path, without the `@`). With `file`, `dst` is optional. Use `template` for text that itself starts with `@`.

### Volume `driver_opts`

Prefix each destination with `secret.`:

```yaml
driver_opts:
  secret.db/db_pass: "{{ op://.. }}"
```

Destinations are relative to the volume root and cannot be absolute.
