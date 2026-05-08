# Contributing

## Development flow

1. Install Python dependencies with `python -m pip install -r requirements.txt`
2. Install frontend dependencies with `npm run install:web`
3. Run tests with `python -m pytest tests -q`
4. Typecheck and build the frontend with `npm run typecheck` and `npm run build:web`
5. Regenerate fixture reports with `python tools/generate_reports.py`

## Pull request expectations

- keep new detection logic deterministic
- include at least one test for each new rule
- document new risk classes in the README or architecture docs
- avoid adding mutable third-party dependencies to CI examples

