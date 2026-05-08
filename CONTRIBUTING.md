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

1. **Fork and branch:** work on a feature branch, not `master`.
2. **One concern per PR:** bug fixes, features, and refactors should be separate.
3. **Match the existing style:** PSR-12, `declare(strict_types=1)`, typed properties and return types.
4. **No new dependencies:** the project is intentionally dependency-free; keep it that way.
5. **Test both storage backends:** if your change touches storage, verify it against both filesystem and MySQL paths.
6. **Update README** if you add or change any public API, option, or environment variable.

## Code Style

- PSR-12 formatting
- Constants before properties, grouped by visibility
- `filter_var(..., FILTER_VALIDATE_BOOLEAN)` for boolean options, not a bare `(bool)` cast
- Constant-time comparison (`hash_equals`) for any security-sensitive string comparison
- All SQL values bound via PDO prepared statements; no interpolation of user-supplied data

## Running Tests

The test suite uses PHPUnit. Install dev dependencies first:

```bash
composer install
```

`APP_SECRET` is injected automatically by `phpunit.xml.dist`. No `.env` file needed.

```bash
# Full suite
vendor/bin/phpunit

# Single file
vendor/bin/phpunit tests/DatabaseTest.php

# Single method
vendor/bin/phpunit --filter testMethodName

# Readable output
vendor/bin/phpunit --testdox
```

`DatabaseTest` requires a MariaDB instance at `127.0.0.1:3306`:

```bash
docker run -d --name ClaudeMariaDB \
  -e MARIADB_ROOT_PASSWORD=Claude \
  -e MARIADB_DATABASE=ClaudeDB \
  -p 127.0.0.1:3306:3306 \
  mariadb:latest
```

If MariaDB is not reachable, `DatabaseTest` skips and the rest of the suite runs normally.

## AI-Assisted Contributions

AI tools are permitted. The following applies without exception.

- You are responsible for every line you submit, regardless of how it was produced.
- AI output must be read, understood, and verified before it appears in a PR. "The model wrote it" is not an answer to a review question.
- Cryptographic code, session handling, and any security-sensitive path require particular scrutiny. LLMs produce plausible-looking implementations that are subtly wrong at a higher rate in these areas than anywhere else.
- Do not submit code you cannot explain.

## License

By submitting a pull request you agree that your contribution will be licensed under the [GNU General Public License v3.0](LICENSE).
