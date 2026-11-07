# Running the CloudDesk test suite

Tests use the dedicated PostgreSQL service in `compose.test.yaml`. It has its own
database, test-only credentials, and the explicitly named
`clouddesk_test_postgres_data` volume. It does not publish a host port and does
not define or start the development PostgreSQL service or its `postgres_data`
volume.

The pytest fixture requires `CLOUDDESK_TEST_DATABASE_URL` and validates that
it identifies the expected test host, user, and database before constructing the
Flask app or running migrations. It has no development-database fallback.

Run the following as one shell block from the project root. The health wait
finishes before tests run, and the final command stops only the test database
while preserving its test volume. It also stops the database when pytest fails.

```bash
set +e
docker compose -f compose.test.yaml up -d --wait test-db
startup_status=$?
if [ "$startup_status" -ne 0 ]; then
  docker compose -f compose.test.yaml stop test-db
  exit "$startup_status"
fi
docker compose -f compose.test.yaml run --rm --no-deps test-runner pytest -q
test_status=$?
docker compose -f compose.test.yaml stop test-db
exit "$test_status"
```

To run a focused file, replace `pytest -q` with, for example,
`pytest -q tests/test_account_cli.py`. Do not add `--volumes` or use
`down -v`; the test volume is retained between runs.
