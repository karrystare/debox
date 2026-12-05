# SFTP fixture

A disposable SFTP server for the `sftp` transport tests:

```sh
docker compose -f connections/sftp/docker-compose.yml up -d
DEBOX_TEST_SFTP=localhost:2222 uv run pytest -m sftp
```

The user is `debox` / `debox_sftp_pw`, writing under `/upload`. The tests upload their own
files, read the server's host key once to pin it, and never touch `~/.ssh/known_hosts`.
