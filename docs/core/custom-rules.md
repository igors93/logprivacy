# Custom Rules

```python
from logprivacy import Cleaner, CleanerPolicy, CustomRegexRule

rule = CustomRegexRule(
    name="employee_id",
    category="employee",
    pattern=r"EMP-\d{6}",
)

cleaner = Cleaner(CleanerPolicy.default().add_rules(rule))
```

## Execution time limits

`CustomRegexRule` and `FieldRule.regex` bound regex execution time
(`timeout_seconds`, default 0.25 s) so a catastrophic pattern cannot stall
logging:

- On Linux/macOS, in the main thread, a private `SIGALRM` timer interrupts the
  regex in-process.
- Everywhere else (Windows, threads of web servers, applications that already
  use `SIGALRM`) one isolated Python worker process runs the regexes. It is
  started once per process (the first call pays its startup) and reused by
  every later call; it is replaced only after a timeout.

A timeout raises `InputLimitExceededError(limit="regex_execution_ms")`; the
logging filter turns it into a safe marker.

Frozen applications (PyInstaller, cx_Freeze, py2exe, Nuitka) cannot start the
worker, because `sys.executable` is the application itself. There, a call that
needs the worker raises `InputLimitExceededError(limit="regex_worker_unavailable")`
instead of launching a second copy of the application. For trusted patterns,
pass `timeout_seconds=None` to run them in-process without a time limit.
