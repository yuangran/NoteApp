# NotesApp

- **Name:** Yu Angran
- **English name:** Terry
- **Student ID:** 2023900899

A small grades application used throughout the Computer Security course. Teachers
record grades and comments for their classes, students read their own grades, and an
admin manages users and classes.

## Coursework

| Assignment | Files |
|---|---|
| Session 02 and Project 1 | [Data-flow diagram](docs/submission/session-02-project-1/NotesApp_Data_Flow_Diagram.md), [STRIDE and risk analysis](docs/submission/session-02-project-1/NotesApp_STRIDE_Table.md) |
| Session 03: comment encryption | [AES-GCM storage](web/comment_crypto.py) |
| Class 4: grade export integrity | [HMAC generation and verification](web/export_integrity.py) |
| Class 5: HTTPS and passwords | [Transit audit](docs/submission/class-05/NotesApp_Transit_Audit.pdf), [password audit](docs/submission/class-05/NotesApp_Password_Audit.pdf) |
| Class 6: JWT forgery | [Unsigned and signed token forgery](docs/submission/class-06/NotesApp_JWT_Forgery.md), [PDF](docs/submission/class-06/NotesApp_JWT_Forgery.pdf) |
| Class 7: JWT fix | [Login hardening](docs/submission/class-07/NotesApp_JWT_Fix.md), [PDF](docs/submission/class-07/NotesApp_JWT_Fix.pdf) |
| Class 8: IDOR fix | [Ownership check on notes](docs/submission/class-08/NotesApp_IDOR_Fix.md), [PDF](docs/submission/class-08/NotesApp_IDOR_Fix.pdf) |
| Class 9: injection fix | [SQL and command injection](docs/submission/class-09/NotesApp_Injection_Fix.md), [PDF](docs/submission/class-09/NotesApp_Injection_Fix.pdf) |
| Class 10: stored XSS fix | [Escaped grade comments](docs/submission/class-10/NotesApp_Stored_XSS_Fix.md), [PDF](docs/submission/class-10/NotesApp_Stored_XSS_Fix.pdf) |
| Class 11: CSRF fix | [Per-session CSRF token](docs/submission/class-11/NotesApp_CSRF_Fix.md), [PDF](docs/submission/class-11/NotesApp_CSRF_Fix.pdf) |
| Class 12: secrets, permissions and Docker | [Rotated secrets and a non-root container](docs/submission/class-12/NotesApp_Secrets_Least_Privilege.md), [PDF](docs/submission/class-12/NotesApp_Secrets_Least_Privilege.pdf) |
| Class 13: login rate limiting | [Count the tries (brute force and spraying)](docs/submission/class-13/NotesApp_Rate_Limiting.md), [PDF](docs/submission/class-13/NotesApp_Rate_Limiting.pdf) |

Report folders are indexed in [docs/submission/README.md](docs/submission/README.md).

## Run it

You need Docker with the Compose plugin. Run these commands from the repository root.

All secrets live in `.env`, which Git ignores. [`.env.example`](.env.example) lists
every name the app needs, without values. Create `.env` from it once, then fill in all
five values; `docker compose` refuses to start while any of them is empty.

```
cp .env.example .env
```

`POSTGRES_PASSWORD`, `JWT_SECRET` and `SECRET_KEY` each get their own random value:

```
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

`NOTESAPP_COMMENT_KEY` (the AES-GCM key for grade comments) and
`NOTESAPP_EXPORT_HMAC_KEY` (a separate HMAC key for grade exports) are base64-encoded
32-byte keys. Reuse the same comment key on later starts to decrypt the stored
comments. Generate each of the two once:

```
python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())'
```

Generate the local certificate and start HTTPS using the commands in
[Class 5: HTTPS and password storage](#class-5-https-and-password-storage) below.
The first start builds the image, launches PostgreSQL, and loads the seed data
automatically. NotesApp encrypts the seeded comments before serving requests.

## Grade export integrity

Use the teacher page's **export CSV** link to download `grades.csv`. The file ends
with `# HMAC: <SHA-256 HMAC>`, computed over the UTF-8 CSV body, including its CRLF
line endings. The HMAC line is excluded from the calculation.

Verify a downloaded file with the server's key:

```
docker compose exec -T web python export_integrity.py < grades.csv
```

The command prints `CHECK PASSED` and exits with status 0 for an unchanged file.
Editing a grade or comment makes it print `CHECK FAILED` and exit with status 1.

Run the integrity checks:

```
docker compose exec -T web python -m unittest discover -s tests -v
```

## Test accounts

| Role    | Username      | Password   |
|---------|---------------|------------|
| Student | `alice`       | `alicepw`  |
| Teacher | `prof.turing` | `teach123` |
| Admin   | `admin`       | `admin123` |

(There are ~30 students in total; each student's password is their username + `pw`,
e.g. `bob` / `bobpw`.)

## Stack

- Python 3.11 + Flask (server-rendered Jinja2 pages and a small JSON API)
- PostgreSQL 15
- Docker Compose (`web`, `db`, and the HTTPS `nginx` service)

## Class 5: HTTPS and password storage

Generate the local certificate:

```sh
mkdir -p nginx/certs
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout nginx/certs/notesapp.key -out nginx/certs/notesapp.crt \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```

Start NotesApp with nginx:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d --build
```

Open `https://localhost`. Nginx terminates TLS on port 443, redirects port 80 to
HTTPS, and forwards requests to `web:5000` inside Docker. The HTTPS overlay removes
the web service's published port 8080.

The local certificate is self-signed. Review its issuer in the browser's
certificate viewer and confirm the local certificate warning to open the app.

Passwords upgrade to Argon2id on successful login. The first successful login for
a legacy account replaces its plaintext password with a salted Argon2 hash.
Subsequent logins verify that hash.

Run the password dictionary exercise from the repository root:

```sh
python3 crack/make_dump.py
python3 crack/crack.py
```

The dictionary is from the course's
[common-passwords.txt](https://kristenpire.github.io/epita-security-labs/class5/assets/common-passwords.txt).
Run the hash-speed measurement in the web container:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml exec -T web python - < crack/benchmark.py
```

Audit reports:

- [Transit audit (Lab 1)](docs/submission/class-05/NotesApp_Transit_Audit.pdf)
- [Password audit (Lab 2)](docs/submission/class-05/NotesApp_Password_Audit.pdf)

## Class 7: JWT hardening

`verify_jwt` accepts only `HS256` tokens and verifies the signature with a long
random secret read from `JWT_SECRET`. The app refuses to start if `JWT_SECRET`
is missing. Since Class 12 the value comes from `.env`, which is never committed.
The value used in Class 7 had been committed to `docker-compose.yml` and pushed, so
it was replaced (see [Class 12](#class-12-secrets-permissions-and-docker)). In a
real deployment the secret comes from a secrets store.

Rebuild after changing the secret or the verification code:

```sh
docker compose up -d --build
```

The report and raw evidence are in
[docs/submission/class-07/](docs/submission/class-07/).

## Class 12: secrets, permissions and Docker

`docker-compose.yml` only names the secrets (`${POSTGRES_PASSWORD}`, `${JWT_SECRET}`,
`${SECRET_KEY}`); their values live in `.env`. `web/app.py` reads them with
`os.environ[...]` and has no fallback values. The values committed before Class 12
are still readable in git history (`git show 9f1e9fe:web/config.py`), so they were
rotated, not just removed: new random values, and a new password on the database
itself.

`POSTGRES_PASSWORD` only takes effect when the database volume is first created. To
change it on an existing volume, put the new value in `.env`, open `psql` in the
database container and run `\password notesapp` at its prompt (the value then never
lands in your shell history), then rebuild:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml exec db psql -U notesapp -d notesapp
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d --build
```

The web container runs as the unprivileged `notesapp` user and can write only its
log, `/var/log/notesapp/app.log` (`rw-r-----`). It mounts nothing from the host: no
Docker socket, no project folder. PostgreSQL publishes no port to the host; the app
reaches it on Docker's internal network. Check the user with:

```sh
docker compose -f docker-compose.yml -f docker-compose.https.yml exec web id
```

It prints `uid=999(notesapp) gid=999(notesapp) groups=999(notesapp)`. The report and
raw evidence are in [docs/submission/class-12/](docs/submission/class-12/).

## Reset

```
docker compose -f docker-compose.yml -f docker-compose.https.yml down -v   # wipes the database volume
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d --build
```

## Updating your fork

The course repository is sometimes updated. Your fork does **not** update by itself.
To pull the latest changes into your fork:

**Easiest (GitHub website):** open your fork, and if it says *"This branch is behind
KristenPire/NoteApp"*, click **Sync fork → Update branch**. Then, in your local clone:

```
git pull
```

**Command line (keeps your own commits):**

```
git remote add upstream https://github.com/KristenPire/NoteApp.git   # once
git fetch upstream
git merge upstream/main
git push
```

Then **rebuild**, because the app code is baked into the Docker image:

```
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d --build
```

A plain `docker compose up` would keep running the old image.
