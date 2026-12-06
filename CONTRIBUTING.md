# Contributing

Thank you for considering a contribution.

The project is under active development; please keep contributions focused and easy to review.

## Before opening a change

1. Check the existing implementation and tests.
2. Avoid unrelated formatting or refactoring.
3. Add or update tests for behavioral changes.
4. Update both English and Persian documentation when user-visible behavior changes.
5. Never include proxy credentials, private endpoints, local database files, tokens, or unredacted logs.

## Local checks

Use the project's declared development dependencies and test configuration. The maintainer has recently used:

```bash
python -m py_compile path/to/changed_file.py
pytest -q
```

Replace the example path with the actual changed Python file. Do not claim tests pass unless they were run against the submitted revision.

## Pull requests

Describe:
- The problem being solved.
- The design and behavioral impact.
- Tests executed and their results.
- Any migration, configuration, or operational impact.
- Documentation changes in both languages.

A formal code of conduct and release process have not yet been selected.
