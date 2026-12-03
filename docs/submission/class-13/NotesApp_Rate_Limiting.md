# NotesApp Login Rate Limiting

Date: 2 December 2026

Class 13 lab ("Count the tries — brute force and rate limiting"), run against the
local NotesApp clone. Nine flaws are already closed; the front door is still a
password, and today Eve does not break the door — she **tries keys**, fast. The
server answers every guess as quickly as it can and counts nothing. One flaw:

- **Flaw #5: no rate limiting.** `/login` checks the password and logs the
  result, but never counts the wrong tries. An attacker can send thousands of
  guesses per minute (brute force), or one common password against every account
  (password spraying), and nothing slows her down or even notices.

The fix is small: the server **counts** the wrong tries — once per account and
once per source address — and after a few of them it refuses to check for one
minute (HTTP `429 Too Many Requests`).

## Local setup note (why the lab stack, not HTTPS)

On this machine `.env` normally sets
`COMPOSE_FILE=docker-compose.yml:docker-compose.local.yml:docker-compose.https.yml`,
so the app is served over TLS behind nginx and the `web` container has **no
published port**. The lab scripts talk to `http://localhost:8080`, so every
command in this class was run with the two-file lab stack instead:

```sh
export COMPOSE_FILE=docker-compose.yml:docker-compose.local.yml
docker compose up -d --build
```

`docker-compose.local.yml` publishes `web` on `127.0.0.1:8080` only (loopback, so
the attack stays on this laptop) and resets db's port. The code fix in
`web/app.py` is the same whichever stack is used.

A caveat this surfaces, documented in "The deeper lesson" below: under the HTTPS
stack every request reaches Flask through nginx, so `request.remote_addr` is
always the nginx container's address. The per-address counter would then be one
shared bucket for the whole site. That is noted as follow-up work, not fixed in
this class.

## Audit line

```text
RATE LIMIT — NotesApp flaw #5 closed

  Attack 1:  admin password found after 147 tries, in 6.0 seconds
             (Argon2 since class 5 — still found, just slower than the ~1s original)
  Attack 2:  4 accounts opened with the one password "teach123"
             (prof.hopper, prof.knuth, prof.lovelace, prof.turing)

  Fix 1:     counter per account (MAX_TRIES=5, WINDOW=60s)
             -> guess.py answers: 200 x 5 , 429 x 195  (Not found)
             -> spray.py: FOUND 4 accounts  (a per-account counter is blind to spraying)
  Fix 2:     counter per address (MAX_TRIES_IP=20)
             -> spray.py: 200 x 20, 429 x 15, FOUND 0 accounts

  Proof:     real alice login                 -> 302
             alice, right password, blocked   -> 429  (Eve can lock alice out)
             bob, untouched                   -> 302
             lock opens by itself after 60s   -> 302

  The price: Eve cannot get in, but with 5 wrong tries a minute she can keep
             alice OUT. Every lock you add, Eve can try to use — so the wait is
             one minute, not forever.
```

## Part 1 — Attack: two ways to guess

The three lab files (`passwords.txt`, `guess.py`, `spray.py`) were downloaded to a
scratch folder, read, and run only against `127.0.0.1:8080`. `guess.py` sends one
`username`/`password` pair to `/login` and reads the status code: `302` = logged
in, `200` = wrong password, `429` = the server refused to check.

**1b. Brute force — many keys, one door.** 200 common passwords against `admin`:

```text
try 147  admin123        -> 302
147 tries in 6.0 seconds. Answers: {200: 146, 302: 1}
FOUND: admin / admin123
```

`admin123` sits at line 147 of the list. The original NotesApp answers in about a
second; here each check is a slow Argon2 verify (class 5), so it took ~6 seconds —
**still found**. Argon2 slows an *offline* attacker who stole the hash database; it
does nothing against a live login door.

**1c. The notebook nobody reads.** The app logs every attempt but counts none:

```text
2026-12-02 ... login failure username='admin'   (x146, all in the same second)
grep -c "login failure" -> 146
```

It saw everything, wrote everything down, and did nothing.

**1d. Password spraying — one key, many doors.** From the class 12 backup leak Eve
knows `prof.turing:teach123:teacher`. She tries `teach123` on all 35 accounts:

```text
try 22  prof.hopper   -> 302
try 23  prof.knuth    -> 302
try 24  prof.lovelace -> 302
try 25  prof.turing   -> 302
FOUND: 4 accounts open with 'teach123': [prof.hopper, prof.knuth, prof.lovelace, prof.turing]
```

Four teacher accounts in half a second, and each one saw only a single wrong try.

## Part 2 — Count the tries, per account

Above the `/login` route in `web/app.py`, a small in-memory counter:

```python
MAX_TRIES = 5        # wrong tries allowed for one account...
WINDOW = 60          # ...in this many seconds
_tries = {}          # key -> timestamps of the recent wrong tries

def recent_tries(key):
    now = time.time()
    _tries[key] = [t for t in _tries.get(key, []) if now - t < WINDOW]
    return _tries[key]
```

Inside `login()`, **before** the password is checked, look at the counter; and on
each wrong try, record the time:

```python
user_key = "user:" + username
if len(recent_tries(user_key)) >= MAX_TRIES:
    log(f"login blocked username={username!r}")
    return render_template("login.html", error="Too many attempts. Wait one minute."), 429
...
recent_tries(user_key).append(time.time())   # just above the "login failure" log
```

Brute force on `admin` is now stopped — the right password at line 147 is never
even looked at:

```text
200 tries in 0.6 seconds. Answers: {200: 5, 429: 195}
Not found.
```

But spraying still wins: each account gets only one wrong try, so no per-account
counter ever reaches 5.

```text
Answers: {429: 1, 200: 30, 302: 4}
FOUND: 4 accounts open with 'teach123'
```

(The one `429` is `admin`, still blocked from the brute-force run just above.)

## Part 3 — Count the tries, per address

The per-account counter does not see Eve walking from door to door. A second
counter, keyed on the source address, does. Its limit is higher because many
people can share one address:

```python
MAX_TRIES_IP = 20
ip_key = "ip:" + request.remote_addr
if (len(recent_tries(user_key)) >= MAX_TRIES
        or len(recent_tries(ip_key)) >= MAX_TRIES_IP):
    ...return 429
...
recent_tries(ip_key).append(time.time())      # count on both keys
```

All the spray traffic comes from one address, so it is stopped at the 21st door —
and the teachers sit after position 20 in the list:

```text
try 20  olivia        -> 200
try 21  peggy         -> 429
try 25  prof.turing   -> 429
Answers: {200: 20, 429: 15}
FOUND: 0 accounts open with 'teach123'
```

Note the two limits never collide by accident: a single-account brute force trips
the per-account limit at 5 and is blocked long before the per-address counter
reaches 20, so it never locks the whole address. The per-address limit only fills
when the tries are spread thin across many accounts — exactly a spraying attack.

## Part 4 — Prove it, and see the price

The counters live in memory, so a restart empties them (`docker compose restart
web`). Then:

```text
4b. real alice login (alice/alicepw)            -> 302   # a fix that blocks real users is no fix
4c. Eve brute-forces alice (her pw not in list) -> {200: 5, 429: 195}, Not found
    the real alice, right password, now          -> 429   # Eve has locked alice out
    bob, untouched                               -> 302
    log: "login blocked username='alice'"
4d. wait ~60s, the real alice tries again        -> 302   # the lock opens by itself
```

**The price.** The counter does not know who is typing. Eve cannot get *in* with a
wrong password — but with five wrong tries a minute she can keep the real alice
*out*. Every lock you add, Eve can try to use against you. That is why the wait is
**one minute and not forever**: a self-clearing lock limits the damage of both the
attacker and the lockout.

## What you hand in

```text
RATE LIMIT — NotesApp flaw #5 closed
  Attack 1:  admin password found after 147 tries, in 6.0 seconds
  Attack 2:  4 accounts opened with the one password "teach123"
  Fix 1:     counter per account   -> guess.py answers: 200 x 5 , 429 x 195
  Fix 2:     counter per address   -> spray.py: FOUND 0 accounts
  Proof:     real alice login                 -> 302
             alice, right password, blocked   -> 429
  The price: with 5 wrong tries a minute, Eve can keep the real alice locked out
             (denial of service), even though she can never guess her way in.
```

The fixed `web/app.py` is committed. The lab files (`passwords.txt`, `guess.py`,
`spray.py`, `users.txt`) are not part of the repository.

## The deeper lesson

Rate limiting makes guessing **slow and visible**, not impossible. Before the fix
`admin` fell in ~6 seconds; after it, at 5 tries a minute, the same 147-guess list
takes about half an hour — time for a strong password to hold and for a human to
see the attack in the log. "Slow is not stopped": the real defences are strong
passwords, a second factor (class 6), and someone who reads the log.

Follow-up work, noted but out of scope for this class:

- **Address behind nginx.** Under the HTTPS stack `request.remote_addr` is always
  nginx's address, so the per-address counter becomes one shared bucket for the
  whole site — anyone could lock everyone out with 20 wrong tries. The fix is to
  have nginx set `X-Forwarded-For` and wrap the app in Werkzeug's `ProxyFix`, but
  **only** when it actually sits behind the trusted proxy; enabling it on the
  direct `:8080` stack would let an attacker spoof the header and bypass the IP
  counter entirely.
- **Shared memory.** The counters are per-process. With more than one worker, or
  more than one container, each would count on its own. A real deployment keeps
  the counters in a shared store (e.g. Redis) or uses a library such as
  `Flask-Limiter`.
- **Exponential backoff.** Doubling the wait on each new block (1, 2, 4, 8 minutes)
  makes a persistent attacker's cost grow fast while a one-off typo still clears
  quickly.
