# Policies

A `CleanerPolicy` controls which rules are active, how findings are masked, and
what happens when a blocked category is detected.

Use one of the built-in factory methods as a starting point, then compose
further with `add_rules()`, `with_masking()`, or `block()`.

---

## CleanerPolicy.default()

**Best for:** general-purpose log cleaning.

Detects emails, credential key=value pairs, bearer tokens, API secrets, HTTP
URLs, and credit-card-like values (using Luhn validation to reduce false
positives).

```python
from logprivacy import clean, CleanerPolicy

clean("email=john@example.com password=hunter2")
# "email=[EMAIL] password=[SECRET]"
```

This is the policy used by `clean()`, `safe_print()`, and `get_safe_logger()`
when no explicit policy is provided.

---

## CleanerPolicy.strict()

**Best for:** environments where IP addresses and phone numbers must not appear
in logs.

Extends `default()` by adding:

- IPv4 address detection (`192.168.1.1` → `[IP_ADDRESS]`)
- Phone-number-like value detection

```python
from logprivacy import Cleaner, CleanerPolicy

cleaner = Cleaner(policy=CleanerPolicy.strict())
cleaner.clean("client_ip=192.168.1.10 email=john@example.com")
# "client_ip=[IP_ADDRESS] email=[EMAIL]"
```

Use strict mode for internal services where IP addresses are considered
operational data, or in any context subject to privacy regulations that treat
device identifiers as personal data.

---

## CleanerPolicy.web()

**Best for:** HTTP access log cleaning.

Focuses on web-specific patterns: URLs, credential key=value pairs, bearer
tokens, and API secrets. Does not include email, credit card, IP address, or
phone rules, which produce more false positives in high-volume request logs.

```python
from logprivacy import Cleaner, CleanerPolicy

cleaner = Cleaner(policy=CleanerPolicy.web())
cleaner.clean("GET /v1/users?token=abc123 HTTP/1.1")
# "GET /v1/users?token=[SECRET] HTTP/1.1"
```

---

## CleanerPolicy.production()

**Best for:** CI pipelines and production safety gates.

Extends `strict()` and **raises a `LogBlockedError`** when a credential, token,
secret, or credit-card-like value is detected, instead of silently masking it.

Use this when you want your application to fail loudly if sensitive data reaches
a log statement rather than quietly replace it.

```python
from logprivacy import Cleaner, CleanerPolicy, LogBlockedError

cleaner = Cleaner(policy=CleanerPolicy.production())

try:
    cleaner.clean("password=hunter2")
except LogBlockedError as exc:
    print(exc)
    # LogPrivacy blocked sensitive categories: credential
```

A `LogBlockedError` is typically a programming error: it means some code is
attempting to log data that should never be logged at all.

---

## Composing policies

All policies are immutable. Every method returns a new policy object.

```python
from logprivacy import CleanerPolicy, EmailRule

# Add a rule on top of default
policy = CleanerPolicy.default().add_rules(EmailRule())

# Replace all rules
policy = CleanerPolicy.default().with_rules(EmailRule())

# Change masking strategy
policy = CleanerPolicy.default(masking="partial")
policy = CleanerPolicy.strict().with_masking("hash")

# Block additional categories
policy = CleanerPolicy.default().block("email")

# Disable specific categories
policy = CleanerPolicy.strict().without_categories("ip_address")
```

---

## Masking strategies

All policies support three masking modes via the `masking` parameter or
`with_masking()`.

| Mode | Example output | When to use |
|---|---|---|
| `"placeholder"` | `[EMAIL]` | Default; readable and safe |
| `"partial"` | `j***@example.com` | When preserving shape helps debugging |
| `"hash"` | `[EMAIL:855f96e9]` | When correlating across log lines without exposing values |

The partial strategy keeps a small, bounded hint of the matched value: at most
a quarter of it, split between both edges, and nothing for values shorter than
12 characters. Emails keep the first character of the local part and the
domain (`j***@example.com`), card numbers keep only the last four digits
(`****1111`). The fill has a fixed width, so the masked output does not reveal
the length of the original value. The hash strategy produces a stable short SHA-256 prefix so you
can find related entries across a log file without seeing the original value.

---

## Sensitive keys in structured data

When `clean()` or `audit()` traverses a dictionary, keys listed in
`policy.sensitive_keys` trigger full redaction of the corresponding value
without inspecting its content.

Default sensitive keys include: `password`, `passwd`, `pwd`, `secret`,
`token`, `api_key`, `apikey`, `access_key`, `access_token`, `refresh_token`,
`client_secret`, `private_key`, `authorization`, `cookie`, `set-cookie`,
`passphrase`, `secret_key`, `session_id`, `sessionid`.

Keys are normalized before matching: camelCase is split, `-`, spaces and `_`
are unified, and case is folded. A key is sensitive when it **equals** a
configured key or **ends with** one at a component boundary. With the defaults,
`db_password`, `userPassword`, `X-Api-Key`, `aws_secret_access_key` and
`refreshToken` are sensitive, while `password_policy`, `token_count` and
`max_tokens` are not. Custom keys behave the same way: with
`sensitive_keys=("ssn",)`, `customer_ssn` is also masked.

---

## Structured controls apply to every API

`field_rules`, `path_rules`, `allowlist` and `sensitive_keys` mean the same
thing wherever a policy is used: `clean()`, `audit()` and `assert_clean()`,
`to_safe_data()` and the JSONL helpers, `get_safe_logger()` /
`LogPrivacyFilter`, and `safe_print()`.

Precedence for one field:

1. a `block` path rule, then a `block` field rule (raises `LogBlockedError`);
2. the allowlist — paths it does not cover are omitted from the output;
3. the first matching path rule;
4. the first matching field rule;
5. `sensitive_keys`;
6. ordinary cleaning of the value.

Entry-point specifics:

- `audit()` evaluates the value as `clean()` would emit it. A field selected by
  a rule or a sensitive key is reported as a finding; a field the allowlist
  omits is not inspected. `truncate` fields are scanned for the part that is
  kept.
- In logging, each `extra` attribute is a top-level field and each positional
  argument is its own root (a dict passed as `%s` is matched like the argument
  of `clean()`). Attributes and named `%(key)s` arguments the allowlist omits
  are replaced with `[REMOVED]` so format strings keep working.

---

## Unknown objects

By default `clean()` replaces objects it cannot classify with
`[UNSUPPORTED:TypeName]` and never calls their `__str__`/`__repr__`, which may
disclose data or run arbitrary code. With `clean_unknown_objects=True` it calls
`str()` on such objects and cleans the resulting text instead.

The option only concerns unknown objects: `None`, `bool`, `int`, `float` and
`complex` always keep their value and type.
