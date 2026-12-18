# Authentication Security Note

## 1. What the service does

The Vidyanta authentication service is a practice login system for a fictional college student portal. It supports user registration, login, checking the currently authenticated user through the `/api/me` endpoint, and logout. The service runs locally on `127.0.0.1` and uses a Map-based in-memory user store and server-side session storage. It is intended for local security practice, not production use.

## 2. What was wrong

| Requirement | Starter weakness | Why it was risky |
|---|---|---|
| S01 / S02 | Password storage did not meet the required slow, salted hashing protections. | Stolen password data could be exposed to offline guessing attacks. |
| S03 / S04 | Registration validation was insufficient. | Invalid emails and weak passwords could be accepted. |
| S05 / S06 | Login validation and error handling needed improvement. | Unexpected input could cause unsafe behavior, and different errors could reveal registered accounts. |
| S07 / S08 / S09 | Account and IP-based rate limiting needed improvement. | Attackers could repeatedly guess passwords or spray passwords across accounts. |
| S10–S15 | Session protections and expiry controls needed improvement. | Attackers could exploit weak or long-lived sessions. |
| S16 / S17 | Account responses and caching protections needed improvement. | Sensitive internal information could be exposed or cached. |
| S18–S20 | Request validation and error handling needed improvement. | Invalid content types, oversized bodies and malformed JSON could create security risks. |
| S21 / S22 | Security logging needed improvement. | Passwords could be exposed in logs, and suspicious login activity could be missed. |

## 3. What I changed

- **Passwords:** Used Node.js built-in `crypto.scryptSync` with random salts and secure password comparison in `src/app.js`.
- **Validation:** Added server-side email and password validation, including length limits and a common-password blocklist.
- **Errors:** Added consistent login failure responses and safer error messages.
- **Rate limits:** Added account-based and IP-based failed-login limits with 15-minute lock periods.
- **Sessions:** Added cryptographically generated session IDs, secure cookie attributes, server-side session invalidation, idle expiry and absolute expiry.
- **Data protection:** Restricted `/api/me` to the permitted user fields and added `Cache-Control: no-store` headers.
- **Request security:** Added JSON content-type checks, request body size limits and malformed JSON handling.
- **Logging:** Added `login_success`, `login_failure` and `login_blocked` events with timestamps, email and IP address, without logging passwords.

Main implementation file: `src/app.js`.

## 4. How I verified it

## 4. How I verified it

- Test output before: `test-output-before.txt` — 23 passed, 4 failed, 5 TODO.
- Test output after: `test-output.txt` — 27 passed, 0 failed, 5 TODO.
- GitHub Actions run: Pending repository push.
- Extra tests: Check `test/my-tests.test.js` for the actual test names.

## 5. Trade-offs and choices

The implementation uses a 15-minute lock period after five failed login attempts for an account and after twenty failed attempts from an IP address. This helps slow down brute-force and password-spraying attacks. Shared IP addresses may cause legitimate users to be affected by IP-based limits. The service uses generic login errors to avoid revealing whether an email is registered. Node.js `scrypt` was selected because it is built in and provides slow password hashing with random salts. The user and session stores are in memory, so they are not suitable for a production deployment.

## 6. What is still missing before real use

Before production use, the service would need HTTPS and HSTS, persistent and shared storage for users, sessions and rate-limit counters, multi-factor authentication, password reset, email verification, a larger breached-password list, monitoring and alerting, and additional security testing.

## 7. Data and privacy

This lab is intended for fictional practice accounts using `@example.com` email addresses. No real passwords or personal account credentials should be used. No secrets, private keys or environment credentials should be committed to the repository.