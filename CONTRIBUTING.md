# Contributing

Thanks for your interest in improving PHP_Sessions.

## Reporting Bugs

Open a GitHub issue with:

1. PHP version and relevant extension versions (`php -m`)
2. The options array / environment variables you passed (redact secrets)
3. What you expected vs. what happened
4. A minimal reproduction script if possible

For security issues, see [SECURITY.md](SECURITY.md) instead.

## Pull Requests

1. **Fork and branch** — work on a feature branch, not `master`.
2. **One concern per PR** — bug fixes, features, and refactors should be separate.
3. **Match the existing style** — PSR-12, `declare(strict_types=1)`, typed properties and return types.
4. **No new dependencies** — the project is intentionally dependency-free; keep it that way.
5. **Test both storage backends** — if your change touches storage, verify it against both filesystem and MySQL paths.
6. **Update README** if you add or change any public API, option, or environment variable.

## Code Style

- PSR-12 formatting
- Constants before properties, grouped by visibility
- `filter_var(..., FILTER_VALIDATE_BOOLEAN)` for boolean options — not a bare `(bool)` cast
- Constant-time comparison (`hash_equals`) for any security-sensitive string comparison
- All SQL values bound via PDO prepared statements — no interpolation of user-supplied data

## Running Tests

There is no automated test suite yet. Manual testing steps:

```bash
# Start a MySQL instance (e.g. via Docker)
docker run -d --name sessions-test -e MYSQL_ROOT_PASSWORD=root \
  -e MYSQL_DATABASE=sessions -p 3306:3306 mysql:8

# Set environment
export APP_SECRET="$(openssl rand -hex 32)"
export MYSQL_HOSTNAME=127.0.0.1
export MYSQL_DB_NAME=sessions
export MYSQL_USERNAME=root
export MYSQL_USER_PASSWORD=root

# Run a smoke-test script against the class
php -f your_test_script.php
```

Test the following combinations:
- `encrypt=false`, `compress=false` — filesystem only
- `encrypt=true`, `compress=false` — filesystem only
- `encrypt=false`, `compress=true` — filesystem only
- `encrypt=true`, `compress=true` — filesystem only
- Repeat the above four with a valid `mysql_credentials` array
- `redundancy=true` with a valid DB connection
- DB connection failure → filesystem fallback

## License

By submitting a pull request you agree that your contribution will be licensed under the [GNU General Public License v3.0](LICENSE).
