# Logging Integration

Use `get_safe_logger()` for the simplest path:

```python
from logprivacy import get_safe_logger

logger = get_safe_logger(__name__)
```

Or add a filter manually:

```python
import logging
from logprivacy import LogPrivacyFilter

logger = logging.getLogger(__name__)
logger.addFilter(LogPrivacyFilter())
```

## Formatter

`LogPrivacyFormatter` accepts the same arguments as `logging.Formatter`
(`fmt`, `datefmt`, `style`, `validate`, `defaults`). The cleaner is
keyword-only:

```python
import logging

from logprivacy import Cleaner, CleanerPolicy, LogPrivacyFormatter

handler = logging.StreamHandler()
handler.setFormatter(
    LogPrivacyFormatter(
        "%(asctime)s %(levelname)s %(message)s",
        cleaner=Cleaner(policy=CleanerPolicy.production()),
    )
)
```

It also works with `logging.config.dictConfig`:

```python
{
    "formatters": {
        "safe": {
            "()": "logprivacy.LogPrivacyFormatter",
            "fmt": "%(levelname)s %(message)s",
        }
    }
}
```

`format()` never raises. When a formatter raises, the standard library prints
the original record message and arguments to `stderr`, which would expose the
values the formatter is meant to protect. Blocked records are rendered as
`[LOGPRIVACY BLOCKED categories=...]`, and any other formatting failure is
rendered as `[LOGPRIVACY FORMAT ERROR type=...]`.
