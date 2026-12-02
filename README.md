# UnWeb

> Evidence-first, bounded security assessment for websites and repositories you are authorised to test.

[![UnWeb CI](https://github.com/iaintsurya/UnWeb/actions/workflows/backend-tests.yml/badge.svg?branch=main)](https://github.com/iaintsurya/UnWeb/actions/workflows/backend-tests.yml)
[![CodeQL](https://github.com/iaintsurya/UnWeb/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/iaintsurya/UnWeb/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/github/license/iaintsurya/UnWeb?cacheSeconds=1)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Node.js 20.19+](https://img.shields.io/badge/Node.js-20.19%2B-339933?logo=nodedotjs&logoColor=white)

**Project status: engineering preview.** UnWeb is locally usable for bounded reconnaissance, passive security observations, repository heuristics, evidence review and remediation planning. It is not a comprehensive vulnerability scanner, penetration-testing engine, or production-ready public service.

Only assess systems that you own or are explicitly authorised to test.

## What it does

UnWeb brings website reconnaissance and lightweight repository analysis into one workflow. It records what the tools actually observed, keeps confidence separate from severity, and makes the limitations of each result visible.

The current release focuses on:

- **Website reconnaissance:** bounded HTTP(S) discovery, same-origin page relationships, assets and conservative JavaScript clues.
- **Security observations:** passive response-header and cookie-attribute checks, plus an opt-in, unauthenticated CORS preflight probe. Cookie values are redacted.
- **Repository analysis:** read-only Python AST and lexical heuristics, dependency inventory, static route inventory and bounded archive handling.
- **Dependency advisory lookup:** exact-version OSV matching for supported npm, PyPI, Go and Cargo coordinates.
- **Evidence and remediation:** saved findings, confidence and validation state, prioritisation, suggested fixes and safe verification guidance.
- **Change tracking:** scan comparisons and posture drift for comparable, known-complete website scans. Incomplete or mismatched scans are not treated as proof that findings disappeared.
- **Exports:** JSON, SARIF 2.1.0 and printable HTML remediation reports.
- **CLI:** local repository scans, website scans, configuration, target-grant workflows and backend diagnostics.
- **Optional browser evidence:** a separate Playwright worker for a single bounded HTTPS render, isolated from API credentials.

### What it does not claim

The current website scanner is primarily a passive reconnaissance and evidence-collection tool. It does not currently provide broad active vulnerability testing, logged-in access-control testing, exploit-chain validation or destructive testing. Repository rules are heuristics, not complete SAST or SCA analysis. Findings must be reviewed in context; an observation or suspected indicator is not proof of exploitability.

See [the assessment model](docs/SECURITY_ASSESSMENT.md) for finding states, evidence requirements, coverage and validation boundaries.

## Architecture at a glance

The browser worker is optional. In production it is a separate non-root container consuming owner-scoped jobs through Redis Streams. The external network policy around that worker must be configured by the operator.

~~~mermaid
flowchart LR
    UI[React dashboard] --> API[FastAPI]
    CLI[UnWeb CLI] --> API
    API --> WEB[Bounded website crawler]
    API --> REPO[Read-only repository analyser]
    API --> OSV[OSV advisory lookup]
    API --> DB[(SQLite scan and report history)]
    API -. optional queued render .-> Q[(Redis Streams)]
    Q --> WORKER[Isolated Playwright worker]
    WEB --> FINDINGS[Evidence and findings]
    REPO --> FINDINGS
    OSV --> FINDINGS
    WORKER --> FINDINGS
    FINDINGS --> UI
~~~

For component boundaries and trust assumptions, read [Architecture](docs/ARCHITECTURE.md) and the [Threat Model](docs/THREAT_MODEL.md).

## Get started

### Requirements

- Python 3.11 or newer
- Node.js 20.19+ or 22.12+
- npm, Bash and curl
- Linux or macOS for the one-command launcher

### Start locally

From the repository root:

~~~bash
git clone https://github.com/iaintsurya/UnWeb.git
cd UnWeb
bash scripts/dev.sh
~~~

The launcher creates the backend virtual environment, installs the project dependencies, starts FastAPI and Vite on loopback, and waits for their readiness checks.

Open:

| Service | Address |
|---|---|
| Dashboard | <http://127.0.0.1:5173> |
| API documentation | <http://127.0.0.1:8000/docs> |
| API readiness | <http://127.0.0.1:8000/api/health/ready> |

Keep the terminal open while using UnWeb. Press Ctrl+C to stop both services.

Local development uses one local owner and SQLite. Redis, the identity gateway and the optional browser worker are not started by this launcher. Do not expose the development server to a public network.


### Windows

The one-command launcher targets Linux and macOS. On Windows, use WSL2 or start the backend and frontend manually in two PowerShell terminals.

Backend:

~~~powershell
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
~~~

Frontend (from the repository root in a second terminal):

~~~powershell
cd frontend
npm ci
npm run dev
~~~

The dashboard and API are available at the same loopback addresses listed above. Keep both terminals open while using the application.

For a guided first assessment, follow the [Local evaluation guide](docs/LOCAL_EVALUATION.md). It explains the dashboard, website scans, repository uploads, comparisons, reports and current limitations. Manual setup instructions and troubleshooting are in [Troubleshooting](docs/TROUBLESHOOTING.md).

## Using the CLI

Install the CLI from the backend directory:

~~~bash
cd backend
python -m pip install -e .
~~~

Initialise its local configuration and check connectivity:

~~~bash
unweb --help
unweb init
unweb doctor
unweb config set api.base_url http://127.0.0.1:8000
unweb config validate
unweb api health
~~~

Examples for authorised targets and repositories:

~~~bash
unweb targets list
unweb scan https://example.com --confirm-authorized
unweb repo scan ./project --confirm-authorized
unweb repo scan ./project --format sarif --confirm-authorized
~~~

Replace the example URL and repository path with targets you own or are explicitly authorised to assess. The confirmation flag is an operator acknowledgement; it does not authenticate you or independently prove permission.

The CLI configuration, command reference and archive safeguards are documented in [CLI Spec](docs/CLI_SPEC.md). The CLI also exposes target verification and revocation workflows; production target grants require DNS ownership verification and do not replace legal authorisation.

## Run the tests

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

GitHub Actions runs the backend checks, frontend build and tests, optional browser-worker image verification, and a production Compose readiness/authentication smoke test. CodeQL analyses the Python and JavaScript/TypeScript code. See the [CI workflow](.github/workflows/backend-tests.yml) and [CodeQL workflow](.github/workflows/codeql.yml).

These automated checks do not replace an independent security review or deployment-specific verification.

## Documentation

| Guide | What it covers |
|---|---|
| [Local evaluation](docs/LOCAL_EVALUATION.md) | Start UnWeb and complete a first website or repository assessment |
| [Security assessment model](docs/SECURITY_ASSESSMENT.md) | Finding states, evidence, coverage and safe validation policy |
| [Architecture](docs/ARCHITECTURE.md) | Services, data flow and component boundaries |
| [API reference](docs/API.md) | HTTP endpoints, request shapes and response behavior |
| [CLI specification](docs/CLI_SPEC.md) | CLI commands and configuration |
| [Browser worker](docs/BROWSER_WORKER.md) | Optional Playwright worker setup and isolation requirements |
| [Deployment](docs/DEPLOYMENT.md) | Production Compose, identity gateway and operational requirements |
| [Environment reference](docs/ENVIRONMENT.md) | Supported environment variables |
| [Backup and recovery](docs/BACKUP_AND_RECOVERY.md) | SQLite backup, restore and Redis recovery guidance |
| [Testing](docs/TESTING.md) | Test strategy and local validation |
| [Threat model](docs/THREAT_MODEL.md) | Trust boundaries, threats and mitigations |
| [GitHub code scanning](docs/GITHUB_CODE_SCANNING.md) | Manual SARIF upload workflow |
| [Release checklist](docs/RELEASE_CHECKLIST.md) | Code, CI, security and deployment release gates |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | Common local and deployment issues |

## Security, privacy and responsible use

UnWeb is designed for explicitly authorised assessments. Its URL handling, request limits, same-origin crawl policy, archive bounds, owner-scoped records and browser-worker isolation reduce risk, but they do not turn the application into a complete SSRF boundary or a safe public service by themselves.

- Do not scan systems without explicit permission.
- Do not use UnWeb for credential attacks, denial of service, persistence, stealth/evasion, broad data extraction or attempts to access internal/cloud metadata services.
- Do not treat a checkbox or DNS TXT challenge as proof of legal authorisation for every service behind a domain.
- Review heuristic and passive results manually. Severity, confidence and validation state are distinct.
- Keep local development bound to loopback. Never expose the unauthenticated local API to a public network.

### Production deployment is not turnkey

A production deployment requires operator-managed controls that are not supplied by the application alone:

- A trusted OIDC/SAML identity gateway protecting frontend and API requests, stripping client-provided identity headers and injecting trusted identities.
- Host/cloud default-deny egress filtering, including target-specific browser-worker egress restrictions. A Docker bridge network and the in-container proxy are not a firewall.
- Protected off-host backups and a tested restore procedure.
- Independently controlled append-only audit retention, deployment monitoring and alerting.
- An independent security review of SSRF, DNS rebinding, redirect handling, archive uploads, identity trust, owner isolation, rate limits and browser scope.

The current SQLite deployment is single-instance and is not designed for horizontal scaling. Review [Deployment](docs/DEPLOYMENT.md), [Threat Model](docs/THREAT_MODEL.md) and [Release checklist](docs/RELEASE_CHECKLIST.md) before deploying.

## Roadmap

The next product work is deliberately incremental: introduce carefully selected low-impact active checks only when their scope, request/time budgets, fixtures, false-positive behavior and limitations can be tested. Authenticated access-control and injection validation require safe owner-provided fixtures and accounts. Deeper language-aware analysis and external operational integrations remain future work.

The project will not silently add destructive testing, credential attacks, denial of service, persistence, stealth/evasion or internal-network probing.

## Contributing

Issues and pull requests are welcome. Before making a large change, open an issue to discuss the behavior and its safety impact. Read [Contributing](CONTRIBUTING.md) for development setup, coding standards, test expectations and the pull-request checklist.

## License

UnWeb is released under the [MIT License](LICENSE).
