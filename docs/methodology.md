# Methodology and design decisions

- **One finding model, defined first.** All modules return `Finding`, so reporting needs no adapters.
- **argparse, not Typer.** Standard library; one dependency fewer.
- **Web (Phase 2).** Read each raw `Set-Cookie` header separately (Requests joins repeated
  headers in `response.headers`), including those set during redirects. Treat CSP
  `frame-ancestors` as framing protection even without `X-Frame-Options`. Keep checks as pure
  functions in `headers.py` / `cookies.py`, so tests need no internet (no `checks.py`).
- **Passwords (Phase 3).** Follow the direction of NIST SP 800-63B-4: length and a blocklist,
  not character-mix rules. Rules: blocklisted, patterned or under 8 characters = Weak;
  8 to 14 = Moderate at most; 15 or more = Strong. This is a heuristic, not proof of strength.
- **Logs (Phase 4).** Parse OpenSSH auth log lines. Count within a time window. Separate
  brute force (one account) from password spraying (many accounts). Flag success after failures.
  Samples use documentation IP ranges (RFC 5737).
- **Reports (Phase 5).** Turn Jinja2 autoescaping on: header values and usernames are
  attacker-controlled and could inject HTML into a report.

## Web checker limits

- It looks at one page as sent to this client; other pages and logged-in views can differ.
- It checks that a CSP exists and reads `frame-ancestors`, not how strong the policy is.
- It does not read policies in HTML `<meta>` tags or cookies created by JavaScript.
- A finding is a configuration observation, not proof that a site can be exploited.

## Password checker limits

- The built-in list is small. `--wordlist` also searches a local list, offline, for the
  password as typed and in lower case. Not being listed does not make it safe.
- It cannot spot names, birthdays, most dictionary words or a password reused elsewhere.

## Log analyzer rules and limits

- Defaults: 5 failures from one address against one account within 10 minutes; 4 accounts
  tried by one address; a success after 5 failures. Change with `--threshold`, `--users`, `--window`.
- Reads OpenSSH logins only. On Kali or Debian: `sudo journalctl -u ssh -o short-iso > ssh.log`.
- It misses slow guessing and attacks spread across many addresses.
- The samples are invented and use documentation IP ranges.

## Reports

- The three checks measure different things, so there is no overall score.
- Reports can contain addresses and user names; `reports/` is ignored by Git.
