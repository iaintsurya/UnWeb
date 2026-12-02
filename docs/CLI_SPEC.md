# UnWeb CLI

The UnWeb CLI is a Python command-line client for the UnWeb API. It provides configuration, diagnostics, authorised website scans, repository-analysis uploads, browser-worker status checks and verified-target grant management.

The installed console command is **unweb**. The CLI package version is currently **0.2.0**.

## Install

From the repository root:

~~~bash
cd backend
python -m pip install -e .
~~~

Check the available commands and initialise the configuration:

~~~bash
unweb --help
unweb --version
unweb init
unweb doctor
~~~

The CLI requires Python 3.11 or newer. Install the development dependencies separately when running the test suite.

## Command map

~~~text
unweb
├── init
├── doctor
├── scan URL
├── config
│   ├── show
│   ├── get KEY
│   ├── set KEY VALUE
│   └── validate
├── api
│   ├── health
│   └── status
├── repo
│   └── scan PATH
├── worker
│   └── status
└── targets
    ├── list
    ├── challenge HOSTNAME
    ├── verify CHALLENGE_ID
    └── revoke TARGET_ID
~~~

Use **unweb COMMAND --help** or **unweb GROUP --help** for the installed command's current option descriptions.

## Configuration

The CLI supports one non-sensitive setting:

| Key | Default | Description |
|---|---|---|
| **api.base_url** | **http://127.0.0.1:8000** | Base URL of the UnWeb API; do not include an endpoint path |

Create or inspect the configuration:

~~~bash
unweb init
unweb config show
unweb config get api.base_url
unweb config set api.base_url http://127.0.0.1:8000
unweb config validate
~~~

The configuration file is stored in the platform-specific user configuration directory under **unweb/config.toml**. On Linux this normally follows the XDG configuration directory.

The effective value follows this precedence:

1. A command-specific **--base-url** option.
2. The **UNWEB_API_BASE_URL** environment variable.
3. The TOML configuration file.
4. The built-in loopback default.

The CLI only accepts the supported **api.base_url** key. It does not store the production authentication-proxy secret or credentials.

## Diagnostics and API status

~~~bash
unweb doctor
unweb api health
unweb api status
unweb worker status
~~~

- **doctor** checks the Python runtime, installed CLI distribution, configuration file, effective API URL, API liveness/readiness and browser-worker health.
- **api health** checks backend liveness.
- **api status** checks API readiness and dependencies.
- **worker status** checks the browser-worker health endpoint. A healthy API does not mean the optional worker is running.

## Website scans

A website scan is submitted to the configured UnWeb API:

~~~bash
unweb scan https://staging.example.com --confirm-authorized
~~~

Options:

| Option | Default | Description |
|---|---:|---|
| **--max-pages** | **8** | Discovery budget from 1 to 30 pages |
| **--target-id** | — | Verified target ID for the hostname |
| **--scope-path PATH** | — | Allowed path prefix; repeat the option for additional prefixes |
| **--confirm-authorized** | off | Required acknowledgement that you own or are authorised to assess the target |
| **--base-url URL** | configured API URL | Override the API base URL for this command |

Example with a narrow path scope:

~~~bash
unweb scan https://staging.example.com \
  --max-pages 12 \
  --scope-path /app \
  --scope-path /api \
  --confirm-authorized
~~~

The CLI rejects page limits outside 1–30. The website endpoint performs a bounded scan and returns a summary with the scan ID, response status, pages analysed and finding counts. The CLI displays up to 20 finding rows.

The authorisation flag is an operator acknowledgement only. It does not authenticate the operator, verify ownership, create a target grant or establish legal permission. For production target grants, first create and verify the DNS challenge using the **targets** commands described below, then pass the returned target ID when scanning.

## Repository scans

The repository command accepts a local directory or a ZIP archive:

~~~bash
unweb repo scan ./my-project --confirm-authorized
unweb repo scan ./my-project.zip --format json --confirm-authorized
unweb repo scan ./my-project.zip --format sarif --confirm-authorized
~~~

Options:

| Option | Default | Description |
|---|---|---|
| **--format** | **table** | Output format: **table**, **json** or **sarif** |
| **--fail-on SEVERITY** | — | Exit with code 5 if a finding meets the requested severity threshold |
| **--confirm-authorized** | off | Required acknowledgement that you own or are authorised to assess the repository |
| **--base-url URL** | configured API URL | Override the API base URL for this command |

Supported severity thresholds are **critical**, **high**, **medium**, **low** and **info**.

A directory is archived locally with bounds and exclusions before upload. A supplied ZIP is validated before upload. The archive is sent to the configured UnWeb API's repository-scan endpoint; it is not analysed offline by the CLI. UnWeb does not execute repository code or install the repository's dependencies as part of static analysis. Archive handling and analysis limitations are described in [Security Assessment](SECURITY_ASSESSMENT.md) and [API](API.md).

The repository analyser produces heuristic findings. JSON includes finding and inventory information; SARIF output is version 2.1.0. Neither format turns a suspected indicator into a confirmed vulnerability.

## Verified target grants

The target commands manage DNS-based hostname ownership challenges and owner-scoped scan grants.

Create a challenge:

~~~bash
unweb targets challenge staging.example.com
~~~

Optional challenge parameters:

- **--ports**: comma-separated TCP ports; default is **443,80**.
- **--scope-path**: comma-separated allowed path prefixes; default is **/**.
- **--base-url**: API base URL override.

The command prints the TXT record name and value that must be published in DNS. After DNS has propagated, verify the challenge:

~~~bash
unweb targets verify CHALLENGE_ID
unweb targets list
~~~

Revoke a verified target grant:

~~~bash
unweb targets revoke TARGET_ID
~~~

**targets list** accepts **--limit** (default 50). A DNS challenge demonstrates control of the hostname at verification time; it does not replace legal authorisation for every application or service behind that hostname. Grants are scoped to the verified hostname, selected ports and path prefixes, and can be revoked.

## Exit behavior

- **0**: command completed successfully.
- **1**: general API error or unexpected command response.
- **2**: invalid arguments, configuration problems, missing files or missing authorisation acknowledgement.
- **4**: the API requires authentication (HTTP 401).
- **5**: the API reports service unavailable (HTTP 503), or a repository finding meets the configured **--fail-on** threshold.
- **6**: the CLI cannot connect to the API or a request times out.

Scripts should treat every non-zero result as a failed command.

## Safety and privacy

- Only assess targets and repositories you own or are explicitly authorised to assess.
- The acknowledgement flags do not authenticate you or prove permission.
- Keep the API URL pointed at an instance you trust. Repository scans upload the selected source archive to that API.
- The CLI configuration intentionally does not store identity-proxy secrets.
- Use **--scope-path** and **--max-pages** to keep website discovery within the approved scope and budget.
- Review repository findings as heuristics and preserve their observed/suspected validation state.
- Do not use the CLI to conduct destructive testing, credential attacks, denial of service, persistence, stealth/evasion or internal-network probing.

See [Local evaluation](LOCAL_EVALUATION.md) for a first-run walkthrough and [Deployment](DEPLOYMENT.md) for production identity and egress requirements.


### Optional active CORS check

`unweb scan <url> --confirm-authorized --active-checks` opts into one bounded, unauthenticated OPTIONS preflight. It sends no cookies, bearer tokens or application data, remains within the approved origin/path scope, and reports only when the reserved unrelated probe origin is accepted together with credentialed CORS. One probe does not prove general origin reflection or data exposure. The option is off by default. Unsupported or failed OPTIONS responses are recorded as inconclusive. This does not validate access to sensitive data or exploitability.
