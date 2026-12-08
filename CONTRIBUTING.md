# Contributing to envdoctor

Contributions, bug reports, and feature ideas are welcome!

## Local Setup

```bash
git clone https://github.com/Maxtraderne/envdoctor.git
cd envdoctor
pip install -e .
python -m unittest discover -s tests -v
```

## Guidelines

- Keep `envdoctor` **zero-dependency** (Python 3.9+ standard library only).
- Add unit tests for every new validation rule, secret pattern, or CLI flag.
- Run `python -m unittest discover -s tests -v` before opening a pull request.
