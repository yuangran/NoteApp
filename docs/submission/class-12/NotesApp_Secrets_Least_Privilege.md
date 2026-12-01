# NotesApp Secrets and Least Privilege

Date: 1 December 2026

Class 12 lab ("Change the locks, take back the keys"), run against the local
NotesApp clone. The question changes from "how do we keep Eve out?" to "if one bug
gets through anyway, how much does Eve get?" Three flaws are found and closed:

- **Flaw #12: secret in Git history.** `web/config.py` was deleted on 9 September,
  but its three secrets are still in the history. The same values had also been
  copied into `docker-compose.yml`, `web/Dockerfile` and `web/app.py`, and the strong
  `JWT_SECRET` made in class 7 was committed and pushed as well.
- **Flaw #6: loose Linux permissions.** The image wrote a world-writable
  `/app/config.env` (`rw-rw-rw-`) and a password backup (`rwxrwxrwx`), and the app
  ran as `root`.
- **Flaw #13: insecure container.** The web container mounted the host's Docker
  socket and the whole project folder (including `.env`), and PostgreSQL was
  published on every network interface.

## Local setup note (why `COMPOSE_FILE` is overridden)

On this machine `.env` sets
`COMPOSE_FILE=docker-compose.yml:docker-compose.local.yml:docker-compose.https.yml`.
The untracked `docker-compose.local.yml`, kept from Session 02, resets web's `volumes`
and db's `ports`. With that default stack `ls /var/run/docker.sock` already answers
"No such file" before any fix, which would hide flaw #13 and prove nothing about the
tracked `docker-compose.yml`. So every command in this class runs with

```sh
export COMPOSE_FILE=docker-compose.yml:docker-compose.https.yml
```

and only the tracked files are tested. The app is at `https://localhost` (nginx and
TLS, as since class 5). After the fix the local overlay changes nothing any more:
web has no volumes and db has no ports left to reset.

## Audit line

```text
SECRETS + LEAST PRIVILEGE — NotesApp flaws #12, #6, #13 closed

  Find:   git show 9f1e9fe:web/config.py
          -> DB password: notesapp_pg_pw_2024 (deleted 9 Sept)
          git grep (today)            -> 4 lines in 3 files
          docker compose exec web id  -> uid=0(root)
          /app/config.env             -> -rw-rw-rw-

  Fix:    3 new secrets in .env (not in Git),
          ${...} in docker-compose.yml, no default in app.py
          ALTER USER on the database
          Dockerfile: USER notesapp, log 0640,
                      no config.env, no backup
          docker-compose.yml: no docker.sock, no /host
          (optional step too: no published 5432)

  Closed: old DB password -> password authentication failed
          id              -> uid=999(notesapp)
          config.env, backups, docker.sock, /host
                          -> No such file or directory, 4 times

  Still works: alice sees grades [x]
               teacher saves a grade [x]
               admin ping [x]
```

## Part 1: what Git remembers

```sh
git log --oneline -- web/config.py
ls web/config.py
git show 9f1e9fe:web/config.py
```

`git log` lists two commits for the file: `9f1e9fe` added it and `aac1eb6` removed it.
`ls` answers "No such file or directory". The file is gone from the working tree,
but `git show` prints all of it:
`POSTGRES_PASSWORD = "notesapp_pg_pw_2024"`, `JWT_SECRET = "s3cr3t"` and
`SECRET_KEY = "dev-session-key"`. Deleting a file only adds a page that says
"deleted"; the old page stays in the history, and every clone has a copy.

The commit message says the config was *moved* to environment variables.
`git grep -n notesapp_pg_pw_2024` on today's tree finds the same password 4 times in
3 files: `docker-compose.yml` lines 7 and 25, `web/Dockerfile` line 17 (written into
`/app/config.env`) and `web/app.py` line 34 (as a fallback default). `dev-session-key`
was still the live Flask key too (`docker-compose.yml:27`, default in `app.py:36`).
The values were moved, never changed.

The class 7 `JWT_SECRET` is a long random value, but it sat in
`docker-compose.yml:26`. It was committed in `c8a1731`, and
`git branch -r --contains c8a1731` shows that commit on `origin/main`, so the
value is on GitHub. A good secret, but burned.

**The old keys still worked.** Before anything was rotated, each one was tried
against the running app (section B of
[`class-12-evidence/before-fix.txt`](class-12-evidence/before-fix.txt)):

| Old key (where it leaked) | Test | Result |
|---|---|---|
| DB password `notesapp_pg_pw_2024` (`9f1e9fe`) | `psycopg2.connect(…, password='notesapp_pg_pw_2024')` from the web container | `OLD PASSWORD STILL WORKS` |
| Flask `SECRET_KEY` `dev-session-key` (`9f1e9fe`) | sign `{"user_id": 1, "role": "admin"}` with Flask's own session serializer, then `GET /admin` with only that cookie | HTTP 200: the admin console, without a login |
| class 7 `JWT_SECRET` (`c8a1731`) | sign a teacher token with `jwt/forge_hs256.py`, then `GET /api/notes/10` | HTTP 200: Eve's Mathematics grade |

Anyone with a clone could therefore act as admin without a password: the session key
in the history was enough. The two extra rows go beyond the lab's database check. They
show that all three leaked keys were still live.

gitleaks (optional in the lab) was not run, because it needs an extra image. The lab
already states its limit: it misses short word-like values such as `s3cr3t` and
`notesapp_pg_pw_2024`. A clean scan is not proof.

## Part 2: change the locks

Rewriting history would not reach the copies other people already have, so the fix
is to make the old values useless.

**2a and 2b: three new secrets, in a file Git never sees.** Three separate
`secrets.token_urlsafe(32)` values (43 characters each) were appended to `.env` as
`POSTGRES_PASSWORD`, `JWT_SECRET` and `SECRET_KEY`. They were generated and written
without being printed. `git check-ignore -v .env` answers `.gitignore:13:.env`, and
`git status` never lists `.env`.

**2c: `docker-compose.yml` holds only names.** Four lines change, one under `db` and
three under `web`:

```yaml
      POSTGRES_PASSWORD: ${POSTGRES_PASSWORD:?Set POSTGRES_PASSWORD in .env first}
      JWT_SECRET: ${JWT_SECRET:?Set JWT_SECRET in .env first}
      SECRET_KEY: ${SECRET_KEY:?Set SECRET_KEY in .env first}
```

The `:?` form, already used for the class 3 and class 4 keys, makes Compose refuse to
start when a value is missing or empty instead of passing an empty string.

**2d: no default in the code.** In [`web/app.py`](../../../web/app.py):

```python
DB_PASSWORD = os.environ["POSTGRES_PASSWORD"]
JWT_SECRET = os.environ["JWT_SECRET"]
SECRET_KEY = os.environ["SECRET_KEY"]
```

A missing variable now stops the app with `KeyError` instead of falling back to a
value anyone can read.

**2e: change the lock on the database itself.** The data volume still held the old
password, and a new value in `.env` does not change it. The new value was read from
`.env` and given to `psql` on standard input, so it appears in no command line and no
shell history:

```sh
pw=$(grep '^POSTGRES_PASSWORD=' .env | cut -d= -f2-)
printf "ALTER USER notesapp PASSWORD '%s';\n" "$pw" \
  | docker compose exec -T db \
      psql -U notesapp -d notesapp -v ON_ERROR_STOP=1
```

It answered `ALTER ROLE`, then the stack was rebuilt with `docker compose up -d --build`.

**Result** (section A of
[`class-12-evidence/after-fix.txt`](class-12-evidence/after-fix.txt)):

| Old key | Now |
|---|---|
| DB password from the history | `FATAL: password authentication failed for user "notesapp"` |
| session cookie signed with `dev-session-key` | HTTP 302 to `/login` |
| token signed with the class 7 `JWT_SECRET` | HTTP 401 `{"error": "unauthorized"}` |

The app connects with the new password from its environment. Everyone was logged
out once because the session key changed, which is expected.

**Keys from classes 3 and 4.** `NOTESAPP_COMMENT_KEY` and `NOTESAPP_EXPORT_HMAC_KEY`
were already in `.env`, and `git log --all -S<value>` finds neither in any commit
(checked without printing them). They were never burned, so they were left
unchanged. Rotating the comment key would also make the stored comments unreadable
unless every comment were decrypted and encrypted again with the new key.

[`.env.example`](../../../.env.example) lists all five names with no values, so the
next developer knows what to fill in. The README's "Run it" section now starts from it.

## Part 3: take back the keys

**3a: look first** (section C of
[`class-12-evidence/before-fix.txt`](class-12-evidence/before-fix.txt)):

```text
$ docker compose exec web id
uid=0(root) gid=0(root) groups=0(root)
$ docker compose exec web ls -l /app/config.env /app/backups/
-rw-rw-rw- 1 root root   50 … /app/config.env
-rwxrwxrwx 1 root root   81 … users_backup.sql
```

Every user in the container could read and change both files. They held
`DB_PASSWORD=notesapp_pg_pw_2024`, `JWT_SECRET=s3cr3t`, `admin:admin123:admin` and
`prof.turing:teach123:teacher`. `/var/run/docker.sock` was the laptop's Docker engine
socket (`srw-rw----`), `/host` was the whole project folder, and `/host/.env`, which
holds every real secret, was readable from inside the container. PostgreSQL listened
on `0.0.0.0:5432`. We stopped at `ls`: the socket was never used.

The class 9 fix closed the injection, but it did not change who the app is. The
`; id` line from class 9 would still have printed `root`.

**3b: fix the image.** In [`web/Dockerfile`](../../../web/Dockerfile), the block that
created `config.env`, the backup and the 0777/0666 permissions is replaced by:

```dockerfile
RUN useradd --system --no-create-home notesapp \
    && mkdir -p /var/log/notesapp \
    && touch /var/log/notesapp/app.log \
    && chown -R notesapp:notesapp /var/log/notesapp \
    && chmod 0750 /var/log/notesapp \
    && chmod 0640 /var/log/notesapp/app.log

USER notesapp
```

This makes three changes. The app runs as a user that is not root. It may write to one
folder, its log, which only its owner can write (`rw-r-----`). `config.env` and the
password backup are not created at all, and a file that does not exist cannot leak.
The code in `/app` stays owned by root, so the app cannot change its own code either.

**3c: fix the mounts.** The whole `volumes:` part under `web` (the Docker socket and
`.:/host`) is deleted from [`docker-compose.yml`](../../../docker-compose.yml). The
optional step is done too: `ports: - "5432:5432"` is deleted under `db`, because the
app reaches the database on Docker's internal network.

## Part 4: prove it

Full transcript: [`class-12-evidence/after-fix.txt`](class-12-evidence/after-fix.txt).

```text
$ docker compose exec web id
uid=999(notesapp) gid=999(notesapp) groups=999(notesapp)
$ docker compose exec web ls -l /app/config.env /app/backups \
      /var/run/docker.sock /host
ls: cannot access '/app/config.env': No such file or directory
ls: cannot access '/app/backups': No such file or directory
ls: cannot access '/var/run/docker.sock': No such file or directory
ls: cannot access '/host': No such file or directory
$ docker compose exec web touch /app/newfile
touch: cannot touch '/app/newfile': Permission denied
```

`docker compose top web` shows that the server process itself runs as UID 999, not
only the `exec` sessions. The log is `-rw-r----- notesapp notesapp`, and the database
port is `5432/tcp` inside Docker only.

**No old value left in the files Git follows.** In this repository the lab's
`git grep -n -e notesapp_pg_pw_2024 -e s3cr3t -e dev-session-key` cannot come back
empty. The class 6 cracking wordlist (`jwt/jwt-secrets.txt`, which has to contain
`s3cr3t`) and the class 6 and 7 reports and evidence quote the dead values on purpose.
Limited to code and configuration, the search prints nothing:

```sh
git grep -n -e notesapp_pg_pw_2024 -e s3cr3t -e dev-session-key \
  -- ':!docs' ':!jwt/jwt-secrets.txt'
```

`git status --short` lists the changed files and the new `.env.example`, and no
`.env`. None of the three new values appears in any tracked or new file. Each value
was checked with `git grep -F` and `grep -rF` without printing it.

**The app still does its job** (section D, over HTTPS with curl):

- `alice` logs in, and her dashboard shows her two grades (Computer Science 10.5 and
  Mathematics 16.2).
- `prof.turing` saves a grade with the form's CSRF token. `POST /grades` returns 302,
  and note 10 keeps its content because it was saved again with its own values.
- `admin` pings `127.0.0.1` and gets `1 packets transmitted, 1 received, 0% packet loss`
  as a normal user, without root.
- The non-root app still writes its log (`login success …`,
  `grade write by prof.turing note_id=10`, `admin ping host='127.0.0.1'`).

The class 4 CSV export (`GET /export.csv` returns 200 with the HMAC line) and the
seven unit tests in `web/tests/` also pass in the non-root container.

## The deeper lesson

No one closes every door, so decide now what Eve finds behind the one she opens.
Before: root, two files full of passwords, a line to the Docker engine, the project
folder with every secret, and three leaked keys that still worked. After: one small
user that can write one log file, and old keys that open nothing. A leaked secret is
fixed by changing it, not by deleting it.
