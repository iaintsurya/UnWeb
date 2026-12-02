# Contributing to UnWeb

Thanks for taking the time to improve UnWeb. Contributions are welcome, especially bug fixes, tests, documentation and narrowly scoped security-assessment improvements.

UnWeb is an authorised assessment tool. Every contribution must preserve explicit scope, bounded resource use, safe defaults and honest evidence reporting.

## Before you start

1. Search existing issues and pull requests to avoid duplicating work.
2. For a substantial change, open an issue first and describe the user problem, proposed behavior, safety impact and tests.
3. Keep changes focused. Avoid combining unrelated refactors, features and formatting changes in one pull request.
4. Never use UnWeb against a system unless you own it or have explicit permission to assess it.

## Development setup

Requirements:

- Python 3.11 or newer
- Node.js 20.19+ or 22.12+
- npm
- Bash and curl for the one-command development launcher

Clone the repository and start the local application:

~~~bash
git clone https://github.com/iaintsurya/UnWeb.git
cd UnWeb
bash scripts/dev.sh
~~~

The launcher starts the backend and frontend on loopback and waits for readiness. It is intended for local development only. It does not start Redis or the optional Playwright worker.

For manual setup, first-run guidance and a complete walkthrough, see [Local evaluation](docs/LOCAL_EVALUATION.md).

## Project layout

| Path | Purpose |
|---|---|
| frontend/ | React, TypeScript and Vite dashboard |
| backend/app/ | FastAPI service, scanner, repository analyser and CLI |
| backend/tests/ | Backend unit and API tests |
| frontend/src/ | Dashboard components, types and frontend tests |
| docs/ | Architecture, security model, deployment and operator guides |
| scripts/ | Local development and maintenance helpers |
| examples/ | Optional integration examples |

## Quality expectations

### Python

- Use type hints on public functions and keep modules focused.
- Prefer clear exceptions and explicit validation over silent fallbacks.
- Keep code Ruff-compatible.
- Do not add unbounded concurrency, unbounded input processing or unbounded network operations.
- Add regression tests for security-sensitive parsing, URL handling, scope enforcement and persistence behavior.

### TypeScript

- Preserve strict typing and use explicit API types.
- Avoid introducing the TypeScript any type unless there is a documented and justified reason.
- Keep components accessible and make loading, error, empty and unavailable states clear.
- Add tests for user-visible behavior and boundary cases.

### Security and evidence

- Keep website requests inside the authorised scope and enforce explicit request, page, byte and time budgets.
- Revalidate scope across redirects and avoid trusting client-supplied ownership or identity headers.
- Treat uploaded repositories and archives as untrusted input. Never execute uploaded code or install its dependencies as part of static analysis.
- Redact secrets and avoid collecting unnecessary sensitive response data.
- Label results accurately as observed, suspected, validated or inconclusive. Do not promote a heuristic into a confirmed vulnerability.
- Keep severity, confidence and validation state separate.
- Do not add destructive checks, credential attacks, denial-of-service behavior, persistence, stealth/evasion, broad data extraction or internal/cloud-metadata probing.
- New active checks must be explicitly authorised, low-impact, tightly scoped, budgeted, covered by safe fixtures, and documented with false-positive behavior and limitations. Do not claim access-control or injection validation without suitable owner-provided test accounts and fixtures.

Read the [Threat Model](docs/THREAT_MODEL.md) and [Security Assessment Model](docs/SECURITY_ASSESSMENT.md) before changing scan behavior, URL policy, finding states, repository ingestion or browser execution.

## Run checks before opening a pull request

Backend:

~~~bash
cd backend
python -m pip install -r requirements-dev.txt
ruff check app tests
python -m pytest -q
~~~

Frontend:

~~~bash
cd frontend
npm ci
npm test
npm run build
~~~

For the full validation strategy, see [Testing](docs/TESTING.md). GitHub Actions also builds the optional browser-worker image and runs the production Compose readiness/authentication smoke test. CodeQL checks Python and JavaScript/TypeScript.

Do not claim checks passed unless they were actually run. Include any checks you could not run and explain why.

## Pull request checklist

Before requesting review, confirm that:

- [ ] The change solves the issue described and stays within its intended scope.
- [ ] Tests cover the normal path, relevant edge cases and security boundaries.
- [ ] Backend lint/tests and frontend tests/build pass, or failures are clearly explained.
- [ ] Documentation and examples match the implemented behavior.
- [ ] User-visible loading, empty, error and unavailable states are handled where applicable.
- [ ] No credentials, private scan data, customer URLs or other sensitive information are committed.
- [ ] No unsupported security claims or misleading finding labels are introduced.
- [ ] Deployment and operational consequences are documented.
- [ ] The pull request description explains the change, validation performed, limitations and any follow-up work.

## Commit messages

Use short, descriptive commit messages. Conventional prefixes are encouraged:

- **feat:** for new behavior
- **fix:** for bug fixes
- **test:** for tests
- **docs:** for documentation
- **refactor:** for behavior-preserving restructuring
- **chore:** for maintenance

Examples:

- **fix:** reject out-of-scope redirect targets
- **test:** cover incomplete scan comparison
- **docs:** clarify browser worker egress requirements

## Reporting security issues

Do not publish sensitive target details, credentials, personal data or weaponisable proof-of-concept material in a public issue. Use GitHub's private vulnerability reporting feature when it is enabled for the repository. Otherwise, contact the repository maintainer through their GitHub profile and share only the minimum information needed to establish a private reporting channel.

## Scope of review

A passing CI run is useful evidence, not a substitute for manual security review. Changes affecting SSRF defenses, DNS resolution, redirects, archive extraction, authentication trust, owner isolation, rate limiting, browser execution or deployment boundaries require especially careful review and targeted tests.

Thank you for helping keep UnWeb useful, safe and honest about what it can verify.
