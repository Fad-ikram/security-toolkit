# How the checks work

## Web

One GET request with a 10 second timeout, following redirects. Certificates are verified and the
page body is not downloaded. It looks at:

- HTTPS on every step
- HSTS, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy and protection against
  framing (CSP `frame-ancestors` or X-Frame-Options)
- Secure, HttpOnly and SameSite on each cookie. Cookie values are never kept.

Not covered: other pages, how strong a CSP is, `<meta>` policies and cookies set by JavaScript.

## Passwords

- Weak: a common password (also with look-alike characters or digits added), a repeated or
  keyboard pattern, or under 8 characters
- Moderate: 8 to 14 characters
- Strong: 15 or more

Length and a blocklist matter more than mixing symbols (see NIST SP 800-63B-4). The built-in
list is small, so `--wordlist` can search a larger one. Names, birthdays and reused passwords
are not detected.

## Logs

Defaults, changed with `--threshold`, `--users` and `--window`:

- 5 failures on one account from one address within 10 minutes
- one address trying 4 accounts within 10 minutes
- a successful login after 5 failures

Whoever connects chooses the username, so the address is read from the end of the line. Slow
guessing and attacks spread over many addresses are missed. To export real logs on Kali or
Debian: `sudo journalctl -u ssh -o short-iso > ssh.log`

## Reports

There is no overall score, because the checks measure different things. HTML output escapes all
text. Reports can contain addresses and usernames, so Git ignores `reports/`. Existing files are
never overwritten.
