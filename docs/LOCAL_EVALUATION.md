# Local evaluation guide

This guide covers the current local-development preview. It is designed for an operator evaluating a site or repository they own or are explicitly authorised to assess.

## 1. Start UnWeb

Requirements:

- Python 3.11 or newer, with the `venv` module available
- Node.js 20.19+ or 22.12+
- npm, Bash, and curl

From the repository root:

```bash
bash scripts/dev.sh
```

The launcher creates the backend virtual environment, installs backend/CLI/test dependencies, installs frontend dependencies when needed, starts FastAPI and Vite on loopback, and waits for both services to become ready.

Open:

- Dashboard: http://127.0.0.1:5173
- API documentation: http://127.0.0.1:8000/docs
- Readiness: http://127.0.0.1:8000/api/health/ready

Keep the terminal open. Press Ctrl+C there to stop both services.

Local development uses the fixed `local` owner and SQLite at `backend/data/unweb.sqlite3`. The launcher intentionally runs without Redis or an identity gateway. Do not bind it to a public interface or expose it through a tunnel.

## 2. Run a website assessment

1. Enter the HTTPS URL of a public website you own or are authorised to assess.
2. Select a page limit. The limit is a discovery budget, not a promise that all pages or routes will be found.
3. Confirm the ownership/permission acknowledgement.
4. Keep the path scope as `/` for the whole origin, or enter only the absolute path prefixes included in your authorisation.
5. Select **Analyse**.

Review:

- **Overview** for the scan summary and discovered evidence.
- **Sitemap** for links observed in fetched HTML.
- **JavaScript** for conservative route/library/source-map clues from scripts that could be fetched.
- **Security** for passive response-header and cookie-attribute observations.
- **Remediation** for stored findings, evidence, confidence, prioritisation, suggested fixes and safe verification guidance.

The scan status distinguishes a complete discovered link queue from an incomplete or historical/unknown crawl. A complete crawl only means that the observed in-scope link queue was exhausted; it does not prove that every route was discovered or every vulnerability class was tested.

## 3. Compare scans over time

1. Run and save an initial scan.
2. Apply any changes through your own normal development/deployment workflow.
3. Run another authorised scan of the same target and scope.
4. Open **Changes**, select the baseline and current scans, then choose **Compare scans**.

The comparison separates new, resolved, persistent, changed, reopened and uncertain findings. UnWeb treats findings absent from an incomplete or historical/unknown crawl as uncertain rather than resolved. Export the comparison JSON when you need to retain or share the record.

## 4. Analyse a repository

Open **Repository** and choose one of the supported inputs:

- Upload a bounded ZIP archive of a repository you are authorised to analyse.
- Enter a canonical public GitHub repository URL and optional branch/tag, then acknowledge authorisation.

The analyser does not execute uploaded repository code or install its dependencies. It uses Python AST checks for selected Python patterns and conservative lexical checks for selected other languages/configuration. Results are heuristic indicators and should be reviewed in context. Dependency inventory is not the same as a complete SCA audit.

Review the dependency inventory, findings, static route inventory and report source identity. Use the JSON or SARIF export for downstream review. The **Correlation** view compares observed website paths with literal routes found in the repository; it does not prove runtime reachability, identity, or exploitability.

## 5. Review posture and evidence

- **Attack Surface** visualises observed and inferred relationships from stored scans, repository reports and verified targets. Treat inferred edges as clues, not confirmed runtime relationships.
- **Posture** aggregates only the stored records available to the current owner. A missing or unavailable metric is not a zero-risk result.
- **Remediation** is read-only guidance. UnWeb does not modify the assessed application or automatically mark findings fixed.
- Website scan JSON, repository JSON/SARIF, remediation JSON and comparison JSON can be exported from their respective views.

## 6. Optional browser jobs

The one-command local launcher does not start Redis or the separate Playwright browser worker. The **Browser Jobs** view therefore requires additional infrastructure and will not be a working part of the minimal local launcher by itself.

The production Compose topology requires a trusted authentication gateway, Redis, an isolated non-root browser worker, and operator-enforced host/cloud default-deny egress controls. A normal Docker bridge is not a per-job egress firewall. Follow the browser-worker and production deployment instructions before enabling browser execution. Do not expose a local unauthenticated development instance to a network.

## 7. Run the automated checks locally

After the launcher has installed dependencies:

```bash
# Backend tests and lint
backend/.venv/bin/python -m pytest -q
backend/.venv/bin/ruff check backend/app backend/tests

# Frontend tests and production build
cd frontend
npm test
npm run build
```

GitHub Actions additionally builds and verifies the non-root browser-worker image, runs the production Compose readiness/authentication smoke test, and runs CodeQL for Python and JavaScript/TypeScript.

## 8. Current limitations

UnWeb is a bounded assessment preview, not a comprehensive penetration-testing or SAST/SCA platform. Current website analysis is primarily passive discovery and configuration evidence. It does not perform logged-in access-control testing, exploit-chain validation, destructive testing, credential attacks, denial-of-service testing, persistence, stealth/evasion, broad data extraction, or internal/cloud-metadata probing.

The production Compose files do not themselves provide an external identity provider or a per-job egress firewall. Production operation still requires an external OIDC/SAML gateway, host/cloud default-deny egress policy, off-host backups and tested recovery, independently controlled append-only audit storage, monitoring, and independent security review.

Only assess targets for which you have explicit permission. A checkbox or DNS proof alone is not a legal engagement record.


For API-based evaluation, the website scan request accepts `active_checks: true` to opt into the single bounded, unauthenticated CORS preflight probe. It is off by default and can also be enabled with the dashboard checkbox or the CLI's `--active-checks` option. See the [security assessment model](SECURITY_ASSESSMENT.md) for exact request behavior and limitations.
