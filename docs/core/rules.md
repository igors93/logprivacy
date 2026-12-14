# Rules

Rules detect sensitive values.

Built-in rule categories:

- `email`
- `url`
- `credential`
- `token`
- `secret`
- `credit_card`
- `ip_address`
- `phone`

Default mode focuses on common web/logging leaks.
Strict mode adds IP addresses and phone-like values.

## What the built-in rules recognize

- **credential**: `key=value` and `key: value` assignments where the key ends
  with a sensitive term (`password`, `passwd`, `passphrase`, `pwd`, `secret`,
  `token`, `api_key`, `secret_key`, `access_key`, `private_key`, `session_id`,
  `credential(s)`, `authorization`, `cookie`, ...). Prefixes are allowed at a
  component boundary, so `db_password`, `x-api-key`, `userPassword` and
  `spring.datasource.password` match while `token_count` and `max_tokens` do
  not. `Authorization` headers are redacted for any scheme (`Bearer`, `Basic`,
  `Token`, `Digest`, `AWS4-HMAC-SHA256`, ...), keeping the scheme visible.
  Passwords embedded in URIs of any scheme (`postgresql://user:pass@host`,
  `redis://:pass@host`) are redacted while the user and host stay visible.
- **secret**: provider tokens (Stripe, OpenAI-style `sk-`, GitHub, GitLab,
  Slack, AWS access key IDs, Google API keys, npm, PyPI, SendGrid, Hugging Face)
  and PEM private key blocks.
- **phone** (strict): formatted numbers — a leading `+`, an area code in
  parentheses, or separators between groups (`+55 11 98765-4321`,
  `(11) 98765-4321`, `555-123-4567`). Unformatted digit runs are recognized
  only next to a phone-like key (`phone=11987654321`, `celular: ...`,
  `userPhone ...`), so order IDs, counters and millisecond timestamps are not
  masked.
- **ip_address** (strict): IPv4 addresses that are not part of a longer dotted
  sequence (`1.2.3.4.5`) and are not introduced as a version (`version 1.2.3.4`,
  `v1.2.3.4`, `release: 1.2.3.4`).
- **url**: HTTP(S) URLs in text keep their scheme, host, path and ordinary
  parameters. User information and the values of sensitive query or fragment
  parameters (`token`, `password`, `api_key`, `code`, `key`, `sig`,
  `X-Amz-Signature`, ...) are redacted, as `clean_url()` does; percent-encoded
  emails in parameter values are redacted too. The rest of the URL is still
  scanned by the other rules. `UrlRule(redact_full=True)` replaces whole URLs
  with `[URL]`.
