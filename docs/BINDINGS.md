[Return to Index](./CONFIGURATION.md)

# Secret Bindings

Every secret in locket is configured as a **binding** of the form `DEST=SOURCE`, or `@path` when the destination can be derived from a file or directory on disk.

The left side is always where the secret goes. The right side is where its content comes from. A leading `@` implies a path on disk rather than inline text.

A source can be:

- Inline template text (`{{ op://... }}`)
- A file on disk containing secret templates (`@/path/to/file.yaml`)
- A directory on disk containing template files (`@/path/to/dir/`, file destinations only)

Whitespace around the destination is ignored. The source is used exactly as written.
A relative path after `@` is resolved against the working directory of the process, even when it is written in a TOML file stored elsewhere.

## File destinations (`inject`, `exec`, `volume`)

Relative destinations are placed inside `--out` (shown as `$out` below, default `/run/secrets/locket`).

| Binding | Result |
| :--- | :--- |
| `db_pass={{ op://.. }}` | `$out/db_pass` |
| `db/db_pass={{ op://.. }}` | `$out/db/db_pass`, parent directories created |
| `/abs/path/key={{ op://.. }}` | exact file at `/abs/path/key` |
| `auth_key=@/tpl/key.pem` | `$out/auth_key`, read from disk and watched |
| `certs/=@/tpl/key.pem` | `$out/certs/key.pem` (file placed inside directory, keeps its name) |
| `app/=@/tpl/app/` | directory tree written under `$out/app/` |
| `/run/secrets/app/=@/tpl/app/` | directory tree written under `/run/secrets/app/` |
| `@/tpl/secrets.yaml` | `$out/secrets.yaml` (name taken from the path as written) |
| `@/tpl/` | directory tree written under `$out/` |

Rules:

1. A trailing `/` on the destination means a directory. If the source is a directory, the destination is always treated as a directory either way.
2. Files and directories on disk must exist at startup, and must be regular files or directories. Relative destinations cannot contain `..` and always stay inside `$out`.
3. An inline template cannot target a directory (there is no filename to use) and cannot omit its destination.
4. Each file or directory on disk can only be bound once. Binding the same source path twice fails at startup. To write one secret to multiple files, use separate inline bindings.
5. When bindings overlap, a binding for a specific file beats a directory binding, and a more specific directory source beats a parent directory.
6. A destination can never overwrite an input. Startup fails if a destination is one of the source files, lies inside a source directory, or is a directory that contains a source. Symbolic links are resolved first, so an alias does not hide an overlap. The same applies to env files read by `exec` and to the status file written by `inject`.

7. A source that is a symbolic link is read through the link, but a derived file name comes from the path as written. `@/tpl/current.pem` produces `$out/current.pem` even when `current.pem` links to `v3.pem`.
8. Every source is read once per injection, up to `--max-file-size`. A source that is too large, is not valid UTF-8 or cannot be read is an error and is never copied to its destination. The `passthrough` policy only covers secrets the provider fails to resolve.

Everything above is checked before the provider is contacted and before anything is written, so a configuration error leaves the disk untouched.

## Environment destinations (`exec`, `compose`)

The destination is a POSIX environment variable name. Directory sources are not supported here.

| Binding | Result |
| :--- | :--- |
| `TOKEN={{ op://.. }}` | variable set from a resolved template |
| `KEY=@/path/key.pem` | variable set to the resolved contents of the file |
| `@/path/.env` | dotenv file: each entry becomes an environment variable |

`--env-file /path/.env` is shorthand for `@/path/.env`.

`LOCKET_ENV_FILE` and `LOCKET_ENV` are one entry per line. Inputs from the environment apply first (`LOCKET_ENV_FILE`, then `LOCKET_ENV`), followed by the flags in the order they are written.

Every file named here must be a regular file when the command starts. Directories, FIFOs and devices are rejected.

## Examples

### CLI

Repeat the flag for multiple bindings:

```sh
locket inject --secret "db/db_pass={{ op://.. }}" --secret "app/=@/tpl/app/"
```

### Environment variable

Use one binding per line. Lines end in LF or CRLF, and a final line ending is optional, so `|` and `|-` both work in Docker Compose. An empty line is an error, and a binding cannot continue onto a second line here. Use the flag or a TOML file for multi-line templates.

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

Table form maps destinations directly to sources. Every key is a destination, and a value starting with `@` is a path on disk:

```toml
[secrets]
db_pass = "{{ op://.. }}"
"db/db_pass" = "{{ op://.. }}"
"certs/" = "@/tpl/cert.pem"
```

A table has no order and cannot name one destination twice. Use the list form when order matters.

A structured entry takes `dst` (optional when using `file`) and exactly one of `template` or `file`. `template` is always treated as literal text with no `@` handling, which makes it useful when a value starts with `@` or a destination contains `=`. Structured entries belong in a list. In the table form, `dst`, `template` and `file` are ordinary destination names:

```toml
[[secrets]]
dst = "motd"
template = "@everyone: deploys are frozen"
```

### Volume `driver_opts`

Prefix each destination with `secret.`:

```yaml
driver_opts:
  secret.db/db_pass: "{{ op://.. }}"
```

Destinations are relative to the volume root. An absolute destination or one containing `..` is rejected when the volume is created, so a volume can never write outside itself. This also applies to the plugin's default secrets.
