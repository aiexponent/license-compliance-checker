# Changelog

All notable changes to the License Compliance Checker project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

**Some builds that passed with 2.0.3 will now fail.** The licenses were not allowed before either: LCC did not apply the rule. Run a scan with the new version before you upgrade a required CI check.

### Fixed
- The bundled policies `ai-ml-strict`, `ai-ml-permissive` and `ai-ml-research` now enforce their denied licenses. They used the keys `allowed` and `denied`, which the policy engine ignored, so a denied license such as `cc-by-nc-4.0` gave a warning or a pass and exit code `0`. Your own policies that use `allowed` and `denied` are enforced too.
- `A AND B` now needs both licenses to be acceptable. `MIT AND SSPL-1.0` passed when `SSPL-1.0` was denied.
- Nested expressions and operators in lower case are read correctly. `A OR B` picks the best option, and the decision records which one.
- `UNKNOWN`, `NOASSERTION` and an empty license never pass, even with `allow: ["*"]`. They need review.
- Different spellings of one license match the same rule: `LicenseRef-` names, `GPL-3.0` and `GPL-3.0-only`, `GPL-3.0+` and `GPL-3.0-or-later`. A rule that denies `AGPL-3.0` also denies `AGPL-3.0-or-later`, unless the policy allows that license by name.
- GNU license names from PyPI match the rules too: `GPLv3`, `GPLv3+`, `GPL-3`, `GPL 3.0`, `GNU General Public License v3 (GPLv3)` and the older `GPL-3.0-with-GCC-exception`. They gave a pass or a warning when `GPL-3.0` was denied. The same is true for AGPL, LGPL and GFDL.
- A name without a version, such as `GPL`, needs review when the policy denies a version of it, such as `GPL-3.0`. It passed with `allow: ["*"]`.
- A rule that denies `GPL`, `AGPL` or another family without a version denies every version of it.
- A rule that names an exception, such as `GPL-2.0-only WITH Classpath-exception-2.0`, matches every spelling of the license.
- A README that says nothing about the license is no longer a second source with an unknown license. This is true for every README in every project, not only for model and dataset cards. A license file that LCC cannot identify still needs review.
- LCC now reads the text below a license heading of a README, such as `## License` or `## 7. License`, a line such as `License: MIT`, and the `license:` line of a card. A license named there is checked like one from a license file. If the text names several licenses, all of them are checked, unless one sentence clearly offers a choice, such as `MIT or Apache-2.0`. The result needs review if the text names a license that LCC does not know, if it names no license and does not point to a license file, if the card says `license: other`, or if the README has words from a short list, such as "non-commercial", "research only", "not for production" and "Commons Clause".
- The README check has limits. LCC does not look for license text in other parts of a README, such as the introduction or a `Legal` section, or in the heading itself, as in `## License: MIT`. Only some common license names near the start of the file are found there. It does not understand every limit in free text, such as "companies with more than 100 employees need a paid license". Read the license section yourself if it says more than a license name.
- The long and short names of other licenses match the rules too: `Mozilla Public License 2.0`, `MPLv2`, `SSPLv1`, `Server Side Public License`, `GNU Affero Public License v3`, `GPL-3.0.0` and the license names that PyPI uses. They gave a pass with `allow: ["*"]`.
- A rule for a version matches every form of that version. `GFDL-1.3` also denies `GFDL-1.3-no-invariants-only`, and `CC-BY-NC-3.0` also denies `CC-BY-NC-3.0-DE`.
- `MIT (GPL compatible)` is no longer a violation when the policy denies the GPL. It needs review.
- Context names such as `2024`, `1.0` and `on` work. YAML reads them as a number or as true. Two contexts with the same name are an error.
- A file or folder in the current folder can no longer replace a policy of the same name. A plain word after `--policy` is always a policy name. To use a file, write a path or a name that ends in `.yml`, `.yaml` or `.json`.
- A policy update through the API is now used when the policy is stored as a `.yml` file. An invalid update is refused and the old policy stays.
- A very long license expression no longer takes many seconds, and a deeply nested one no longer stops the scan. It needs review.
- A policy name can no longer lead out of the policy folder. `lcc policy create --name ../x`, or an imported file with `name: ../x`, wrote a file outside it. A name that contains `/` or `\` is an error.
- LCC works with a read-only policy folder. It uses the bundled copy of a policy that it cannot update. `lcc policy import`, `create` and `delete` say that they cannot write there.
- Messages and decisions show only the start of a list or mapping from a policy, and error messages also shorten long text. A very small policy with many YAML aliases could fill the memory.
- The API refuses a policy update with another `name` in the content (status `400`). A policy that cannot be loaded stays in the list of policies, with the status `error` and the reason.
- If two sources report different licenses for one component, every license is checked. LCC no longer picks the one that passes.

### Changed
- `--context` with a name the policy does not have is an error (exit code `1`). It was ignored.
- If the active policy cannot be loaded, the scan stops with exit code `1`. It continued without a policy.
- LCC rejects a policy file with a mistake that would make it ignore a rule. The message names the mistake. `lcc policy validate` shows it too. LCC rejects:
  - unknown keys, at the top level, in a context and in an override. Use the prefix `x-` for your own keys. Common information keys, such as `owner`, `notes`, `approved_by` and `ticket`, are accepted in all three places.
  - a date limit in an override, such as `expires`. LCC does not end an override by date, so the exception would stay in force.
  - repeated keys, and two `<<` lines in one place. YAML keeps only the last one.
  - an entry in `deny` or `review` that holds more than one license, such as `GPL-3.0, AGPL-3.0`. In `allow`, any text is accepted.
  - an entry in `allow`, `deny` or `review` that is not text.
  - an entry in `deny` or `review` that holds a versioned license ID and other words, such as `GPL-3.0 - strong copyleft`.
  - an override with a `decision` other than `pass`, `warning` or `violation`. `allow`, `review` and `deny` mean the same.
  - a license in `deny_reasons` that is not in `deny` or `review`.
  - a license in `review_reasons` that is not in `review` or `deny`, if LCC would pass that license.
- A `review` rule is now stronger than an `allow` rule. `allow: ["*"]` with `review: [GPL-*]` passed `GPL-3.0-only`. It now gives a warning. An `allow` entry that names the license without a wildcard is still stronger than a wider `review` entry: `allow: [LGPL-2.1-only]` with `review: [LGPL-*]` passes `LGPL-2.1-only`. The results of the bundled policies do not change.
- An empty policy name or context is an error (exit code `1`). `--policy "$POLICY"` with an empty variable ran the scan without that policy. The same is true for an empty `--context`, `LCC_POLICY_CONTEXT`, `LCC_POLICY_DIR`, and for `active_policy` and `policy_context` in the config file. If you leave them out, nothing changes.
- A license name that LCC does not know gives a warning if the policy has no `allow` list, or if it has `allow: ["*"]` with a `deny` or `review` list. It gave a pass. Examples are `UNLICENSED` and `LicenseRef-Commercial`. To accept such a name, add it to `allow`.
- `MIT License`, `BSD License`, `Apache Software License` and similar names are known names. `MIT License` is the same as `MIT`. A name without a version, such as `BSD License` or `GPL`, gives a warning if the policy denies or reviews a version of it.
- A context without any rules is an error when a scan uses it. `lcc policy validate` names it.
- Two policy files with the same name, such as `team.yml` and `team.yaml`, are an error. LCC used the `.yml` file without a message. If one of them is a bundled policy that you did not edit, LCC uses the other one.
- `lcc policy validate` accepts a policy name as well as a file path.
- `lcc policy delete` does not delete the active policy.
- `ai-ml-strict` denies whole families, as its comments say: every RAIL, Llama, CC BY-NC, CC BY-ND, CC BY-SA, GPL, AGPL, LGPL, MPL and SSPL version. `ai-ml-permissive` denies every CC BY-NC, CC BY-ND and AGPL version and `GPL-3.0-or-later`. The `saas` context of `permissive` denies `GPL-3.0-or-later`.
- Copies of the bundled policies in `~/.lcc/policies` are updated if you did not edit them. Edited copies are kept.

### Added
- `dual_license_mode: all` in a policy context requires every option of an `OR` expression to be acceptable.

### Planned
- SBOM API endpoints (currently CLI-only due to library migration)
- Policy write operations via API (POST, PUT, DELETE endpoints)
- Email notifications for policy violations
- Slack/Teams integration for alerts
- Support for additional languages (PHP, Swift, Kotlin)
- Advanced SBOM features (vulnerability integration)

---

## [2.0.3] - 2026-11-15

### Fixed
- A model referenced by its Hugging Face ID no longer takes the license of the project being scanned. When the Hub lookup failed (for example `401 Unauthorized` on a gated model), ran in `--offline` mode, or returned no usable license, LCC read the project's own `LICENSE` file and showed that license with `PASS` for the model. Such a model is now reported as `Unknown` and `UNRESOLVED`.

### Changed
- A scan that contains such a model now exits with `2`, because an unresolved license counts as a violation.
- The PyPI summary now reads "License Compliance Checker (LCC): scans dependency licenses, checks them against a policy, and writes CycloneDX and SPDX SBOMs."
- Minimum versions raised: `gitpython` 3.2.1, `python-jose` 3.5.0, `fakeredis` 2.40.0 and `starlette` 1.10.0.

### Documentation
- The README was rewritten from tested output. Commands and options that do not exist were removed, and the exit code table was corrected.

---

## [2.0.2] - 2026-10-04

### Fixed
- `lcc sbom generate` now reads the report written by `lcc scan --format json`. In 2.0.1 it only understood the internal ScanResult shape, so it wrote a CycloneDX or SPDX SBOM with no components while reporting success.
- `lcc sbom generate` now fails with a clear error when the input is not an LCC scan report, instead of writing an empty SBOM.
- SBOMs record the installed LCC version as the generating tool (was hard-coded to `0.1.0`).
- CycloneDX SBOMs now include `--project-name` and `--project-version` as the BOM's root component, with the scanned components as its dependencies. These options were accepted but ignored.

### Documentation
- Quick Start step 2 now writes `scan-report.json`, which step 4 (`lcc sbom generate`) reads.

---

## [2.0.1] - 2026-09-22

### Added
- Expanded CI test matrix to include Python 3.13 (`["3.11", "3.12", "3.13"]`).
- Surfaced and directly linked the live Material for MkDocs documentation portal at `https://aiexponent.github.io/license-compliance-checker/` across `README.md` and PyPI packaging metadata.
- Added comprehensive 8-format Supported Export Formats reference matrix in `README.md`.

### Changed
- Hard-gated type checking in CI by removing `continue-on-error: true` from the `mypy` step.
- Normalized all GitHub Action versions across CI, scan, docs, and publish workflows to official LTS tags (`actions/checkout@v4`, `actions/setup-python@v5`, `actions/setup-node@v4`, `actions/upload-artifact@v4`, `actions/download-artifact@v4`).
- Updated project and repository URLs to point to the `aiexponent` GitHub organization (`https://github.com/aiexponent/license-compliance-checker`).
- Clarified in `README.md` and FAQ that SARIF export is not supported, preventing phantom capability claims for security pipelines.
- Hardened the Kubernetes deployment example secret (`examples/k8s/secret.yaml`) to be clearly marked as template-only.

### Fixed
- Resolved 142 typing errors across 36 files in `src/lcc/`, bringing mypy errors down to 0 across all 99 source files.
- Fixed a latent runtime bug in `policy/testing.py` where generators were incorrectly chained using bitwise OR (`|`).
- Fixed missing `Job` import in CLI background queue worker processing (`src/lcc/cli/main.py`).
- Fixed SPDX document serialization in `src/lcc/sbom/spdx.py` by utilizing `write_document_to_stream` with an in-memory buffer.
- Fixed filesystem license detection in `src/lcc/resolution/filesystem.py` to identify the primary license expression rather than matching the first arbitrary keyword.
- Fixed the publish workflow test step to install all required test extras (`.[all,test]`).

---

## [2.0.0] - 2026-07-19

### Breaking changes
- The default install is the scanner core only. The REST API, database, and job
  queue move to the `server` extra and the AI provider to the `ai` extra. Install
  `license-compliance-checker[all]` for the full stack.
- `lcc server` binds to `127.0.0.1` by default. Pass `--host 0.0.0.0` to expose it
  on all interfaces.
- The scan API rejects an arbitrary local filesystem `path` by default. Provide a
  GitHub `repo_url`, or set `LCC_API_ALLOW_LOCAL_PATH` to opt in.

### Added
- `lcc assess` and `lcc compliance-pack` commands for EU AI Act Article 53.
- AI model license resolution from model-card metadata, with restrictive licenses
  (Llama, Gemma, OpenRAIL) surfaced rather than passed silently.
- A pip-audit dependency-vulnerability gate in CI.
- `.pre-commit-hooks.yaml` so the scanner can run as a pre-commit hook.

### Changed
- The REST API compliance-pack download returns the same four-file pack as the
  CLI: report JSON, report HTML, training-data summary, and copyright template.
- CI enforces the test suite; a failing test now fails the build.

### Fixed
- The `lcc sbom` subcommands and `lcc report generate` crashed on invocation and
  now run. The SBOM validator and generators work against cyclonedx v11 and
  spdx-tools 0.8.
- Offline mode no longer calls the HuggingFace Hub API.
- A stale or invalid active policy no longer aborts a scan.
- README command examples and capability claims were corrected: SBOM input is a
  positional argument, there is no SARIF output, and the AI license list and
  assessment scope now match the code.

### Security
- Removed the fixed default admin credential. The initial admin password comes
  from `LCC_ADMIN_PASSWORD`, or is generated and logged once.
- JWT tokens are validated by type, so a refresh token cannot authenticate a
  request that expects an access token.
- Repository clone URLs are validated, blocking non-http(s) transports and
  command-line option injection.
- Raised security floors for gitpython, python-multipart, starlette, urllib3,
  idna, cryptography, mako, click, and pyjwt.

---

## [1.1.0] - 2026-04-12

### Security
- **POST /scans rate limited** — added `10/minute` rate limit; was previously unprotected
- **CORS default hardened** — changed from `"*"` to `""` (must be explicitly configured via `LCC_ALLOWED_ORIGINS`)
- **Admin reset scoped** — `/admin/reset` now only deletes LCC-namespaced Redis keys (`scan:*`, `lcc:*`), not `flushdb()`
- **Worker path containment** — scan paths validated to stay within `LCC_WORKSPACE` or system temp directory; prevents path traversal
- **Git history audited** — confirmed no secrets ever committed to repository

### Added

#### Agentic AI Era Capabilities
- **HuggingFace Hub API resolver** (`src/lcc/resolution/hf_hub_resolver.py`) — scans Python, YAML, and JSON files for model ID references (`from_pretrained("org/model")`, `model_name_or_path`, `--model` args) and fetches license/metadata from the HF API without requiring local download
- **GGUF/ONNX model detection** — `HuggingFaceDetector` now supports `.gguf` (Ollama/llama.cpp) and `.onnx` files; infers model family from filename; reads GGUF binary metadata header
- **Dataset risk registry** — 15 datasets classified with commercial use risk; OpenAI API outputs, ChatGPT, ShareGPT, Books3, and The Pile flagged as high/critical risk with explanatory notes
- **`--include-transitive` CLI flag** — surfaces transitive dependency analysis with lock file validation and guidance when no lock file is present

#### Regulatory
- **Honest Article 53 framing** — `ARTICLE_53_SCOPE_NOTE` added to all EU AI Act assessment outputs; clearly states this is audit evidence for documentation obligations, not a full legal compliance determination

### Fixed
- `datetime.utcnow()` → `datetime.now(UTC)` in `database/models.py` (Python 3.12 deprecation)
- `warnings_count` now computed via `WarningAnalyzer.analyze_scan()` in the scan worker — was always 0 previously
- `GET /scans/{id}/warnings` returns real warning analysis instead of an empty stub
- Performance tests: corrected `Scanner(detectors, resolvers, config)` constructor signature (was passing wrong argument order)
- Performance tests: corrected `scanner.scan(project_root=Path(...))` call signature
- Integration tests: removed `500` from acceptable status codes — unhandled server errors are no longer considered passing
- `tests/performance/test_resolver_performance.py`: replaced non-existent `PackageInfo` with `Component(type=ComponentType.PYPI/NPM, ...)`
- GitHub Actions: removed invalid `secrets` context from `if:` conditions in `publish-pypi.yml` and `test-pypi.yml`
- GitHub Actions: license scan step changed from hard-fail to warning-only for dev dependency violations

### Tests
- 393 tests passing (was 228 in v1.0.0)
- Added: `tests/detection/test_hf_reference_detector.py` (23 tests)
- Added: `tests/detection/test_gguf_detection.py` (10 tests)
- Added: `tests/regulatory/test_dataset_risk_registry.py` (23 tests)

---

## [1.0.0] - 2026-02-06

### Added
- FastAPI-based REST API with JWT authentication and role-based access control
- Async scan worker using ARQ + Redis for background job processing
- PostgreSQL persistence via async SQLAlchemy
- Multi-ecosystem detection: Python, Node.js, Go, Rust, Ruby, Java/Gradle, .NET
- HuggingFace model and dataset detection with model card parsing
- AI-specific license registry: RAIL, OpenRAIL, Llama, Gemma, Mistral, BigScience and more
- EU AI Act Article 53 regulatory assessor
- NIST AI RMF, ISO 42001, and US EO 14110 framework scaffolding
- CycloneDX and SPDX SBOM generation
- CLI with Rich output, JSON/SARIF/CSV formats
- Prometheus metrics, structured JSON logging, request trace IDs
- Docker Compose production deployment
- GitHub Actions CI with Python 3.11 + 3.12 matrix

---

## [0.3.0] - 2024-10-30 - Phase 3: AI-Native

### Added

#### AI/ML Support
- **Hugging Face Model Detection**: Automatic detection of models from Hugging Face Hub
- **Hugging Face Dataset Detection**: Detection of datasets with license information
- **AI License Support**: 17+ AI-specific licenses (OpenRAIL variants, Llama 2/3/3.1, Gemma, etc.)
- **Dataset License Support**: 15+ dataset licenses (Creative Commons, ODC, CDLA, ImageNet, COCO, etc.)
- **AI/ML Policies**: Three AI-specific policy templates (research, permissive, strict)

#### SBOM Generation
- **CycloneDX Support**: Generate CycloneDX 1.5 format SBOMs
- **SPDX Support**: Generate SPDX 2.3 format SBOMs
- **Multiple Output Formats**: JSON, XML, YAML, and tag-value formats
- **CLI Commands**: Complete SBOM generation via CLI (`lcc sbom`)
- **Metadata Enrichment**: Project name, version, author, supplier metadata

#### REST API
- **FastAPI Backend**: Modern, high-performance API server
- **JWT Authentication**: Secure token-based authentication
- **User Management**: Create users, manage roles, API keys
- **Scan Endpoints**: Create scans, list scans, get scan details
- **Policy Endpoints**: List policies, get policy details
- **Dashboard Endpoint**: Aggregated statistics for visualization
- **GitHub Integration**: Scan repositories directly via URL
- **Rate Limiting**: 100 requests/minute per endpoint
- **OpenAPI Documentation**: Interactive API docs at `/docs`

#### Professional Dashboard
- **Next.js 14 App Router**: Modern React-based web interface
- **Authentication**: Secure login with JWT tokens
- **Scans Page**: List all scans with filtering and search
- **Scan Details**: Detailed findings view with violations and warnings
- **Policies Page**: View and explore policy configurations
- **Analytics Page**: License distribution, trends, compliance metrics
- **Dashboard**: Overview with statistics and visualizations
- **SBOM Page**: Instructions and CLI commands for SBOM generation
- **Account Page**: User profile and settings
- **Dark Mode**: Full dark mode support with theme toggle
- **Responsive Design**: Mobile-friendly interface

#### Documentation
- **USER_GUIDE.md**: Comprehensive user guide (700+ lines)
- **POLICY_GUIDE.md**: Policy creation and management guide (550+ lines)
- **API_GUIDE.md**: Complete REST API documentation (800+ lines)
- **TROUBLESHOOTING.md**: Common issues and solutions (450+ lines)
- **FAQ.md**: Frequently asked questions (350+ lines)
- **CONTRIBUTING.md**: Contribution guidelines (330+ lines)
- **VIDEO_SCRIPT.md**: Video tutorial script (400+ lines)
- **CHANGELOG.md**: This file

### Changed
- **Multi-Source Resolution**: Enhanced resolution chain with ClearlyDefined, GitHub, and filesystem
- **Policy System**: Extended policy syntax with AI-specific license support
- **Detection System**: Improved detector architecture for AI/ML components
- **CLI Enhancement**: Added `sbom` subcommand for SBOM generation
- **Configuration**: Extended config.yaml with AI-specific settings

### Fixed
- GitHub rate limit handling with retry-after support
- SPDX expression parsing for complex dual licenses
- License detection accuracy for AI models
- Database connection handling in multi-threaded scenarios
- CORS configuration for dashboard-API communication

### Tests
- 87+ Phase 3 tests with 100% pass rate
- AI model detection tests
- Dataset detection tests
- SBOM generation tests (CycloneDX and SPDX)
- API endpoint tests
- Authentication tests
- Policy evaluation tests with AI licenses

---

## [0.2.0] - 2024-10-15 - Phase 2: Advanced Features

### Added
- **GitHub Resolver**: License resolution from GitHub API
- **ClearlyDefined Resolver**: Curated license data from ClearlyDefined
- **Custom Resolvers**: Support for custom resolution logic
- **Multi-Source Resolution**: Chained resolution with fallback
- **Policy Contexts**: Multiple contexts per policy (dev, prod, etc.)
- **Dual-License Handling**: Preferences for dual-licensed components
- **YAML Policies**: Human-readable policy files
- **Policy Validation**: `lcc policy validate` command
- **Policy Listing**: `lcc policy list` command
- **HTML Reporter**: Generate HTML compliance reports
- **Markdown Reporter**: Generate Markdown reports
- **Report Templates**: Customizable report templates
- **SQLite Database**: Persistent storage for scan results
- **Caching System**: TTL-based cache for resolver results
- **Configuration File**: `~/.lcc/config.yaml` for settings
- **Environment Variables**: Support for `LCC_*` env vars
- **Verbose Logging**: `--verbose` flag for debugging

### Changed
- Improved CLI output with colors and formatting
- Enhanced error messages and debugging info
- Optimized scanning performance (2-3x faster)
- Better handling of malformed package files

### Fixed
- Memory leaks in long-running scans
- Concurrent resolver race conditions
- Unicode handling in license texts
- Windows path compatibility issues

---

## [0.1.0] - 2024-10-01 - Phase 1: Foundation

### Added
- **Initial Release**: First public version of LCC
- **Multi-Language Detection**: Python, JavaScript, Go, Rust, Java, Ruby, .NET
- **Package Manager Support**: npm, pip, Cargo, Maven, Gradle, Bundler, NuGet
- **Registry Resolver**: License resolution from PyPI, npm, crates.io
- **Basic Policy Engine**: Simple allow/deny lists
- **CLI Tool**: `lcc scan` command for scanning projects
- **JSON Reporter**: Machine-readable scan results
- **Console Reporter**: Human-readable terminal output
- **Docker Support**: Official Docker images
- **Documentation**: README with basic usage instructions
- **GitHub Repository**: Open-source repository with Apache-2.0 license

### Detectors
- **Python**: pip, requirements.txt, pyproject.toml, setup.py, Pipfile
- **JavaScript**: npm, yarn, pnpm, package.json, package-lock.json
- **Go**: go.mod, go.sum
- **Rust**: Cargo.toml, Cargo.lock
- **Java**: Maven (pom.xml), Gradle (build.gradle)
- **Ruby**: Gemfile, Gemfile.lock
- **.NET**: .csproj, packages.config

### Resolvers
- **PyPI Resolver**: License info from PyPI registry
- **npm Resolver**: License info from npm registry
- **Crates.io Resolver**: License info from Rust registry
- **Filesystem Resolver**: LICENSE file detection

---

## Release Notes

### Version Numbering

LCC follows [Semantic Versioning](https://semver.org/):
- **MAJOR** version (X.0.0): Incompatible API changes
- **MINOR** version (0.X.0): New features, backwards compatible
- **PATCH** version (0.0.X): Bug fixes, backwards compatible

### Upgrading

#### From 0.2.x to 0.3.x

**Breaking Changes**:
- SBOM API endpoints temporarily disabled (use CLI instead)
- Policy file format unchanged (fully compatible)
- Database schema updated (automatic migration on first run)

**New Features**:
- AI/ML license detection
- Professional web dashboard
- REST API with authentication
- SBOM generation (CycloneDX and SPDX)

**Upgrade Steps**:
```bash
# Backup database
cp ~/.lcc/lcc.db ~/.lcc/lcc.db.backup

# Pull latest Docker images
docker-compose pull

# Restart services
docker-compose down
docker-compose up -d

# Or upgrade via pip
pip install --upgrade license-compliance-checker

# Create admin user for dashboard
lcc auth create-user admin password123 --role admin
```

#### From 0.1.x to 0.2.x

**Breaking Changes**:
- Policy file format changed from JSON to YAML
- CLI flag `--policy-file` renamed to `--policy`

**Migration**:
```bash
# Convert policy from JSON to YAML
# Old (0.1.x): policy.json
# New (0.2.x): policy.yaml

# Manual conversion needed
```

---

## Deprecation Notices

### Deprecated in 0.3.0
- **SBOM API Endpoints**: Temporarily disabled due to cyclonedx-python-lib v11.x migration
  - **Alternative**: Use `lcc sbom` CLI commands
  - **Timeline**: Will be re-enabled in 0.4.0
  - **Impact**: API users should use CLI for SBOM generation

### Removed in 0.3.0
- None

### Planned for Deprecation
- **SQLite-only support**: PostgreSQL support planned for 1.0.0
- **Single-instance deployment**: Multi-instance support planned for 1.0.0

---

## Security

### Security Updates

If you discover a security vulnerability, please email security@lcc.dev. Do not open a public issue.

**Response Timeline**:
- Acknowledgment: Within 24 hours
- Fix: Within 7 days for critical issues
- Disclosure: Coordinated disclosure after fix is released

### Known Security Issues
- None at this time

---

## Contributors

Thank you to all contributors who helped with this release!

### Phase 3 (0.3.0) Contributors
- Core team: [List maintainers]
- Community contributors: [List contributors]
- Special thanks: [List special acknowledgments]

### How to Contribute

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to contribute to LCC.

---

## Links

- **Homepage**: https://github.com/aiexponent/license-compliance-checker
- **Documentation**: https://aiexponent.github.io/license-compliance-checker/
- **GitHub**: https://github.com/aiexponent/license-compliance-checker
- **Issue Tracker**: https://github.com/aiexponent/license-compliance-checker/issues
- **Discussions**: https://github.com/aiexponent/license-compliance-checker/discussions
- **PyPI**: https://pypi.org/project/license-compliance-checker/

---

## Acknowledgments

### Open Source Dependencies

LCC is built on the shoulders of giants. Thank you to:

- **FastAPI**: Modern Python web framework
- **Next.js**: React framework for the dashboard
- **shadcn/ui**: Beautiful UI components
- **CycloneDX**: SBOM standard and Python library
- **SPDX**: SBOM standard and Python tools
- **Hugging Face**: Model and dataset hub APIs
- **ClearlyDefined**: Curated license data
- **GitHub**: API for license detection
- And many more amazing open source projects!

### Inspiration

LCC was inspired by:
- **FOSSA**: Commercial license compliance tool
- **Snyk**: Vulnerability and license scanning
- **Black Duck**: Enterprise license compliance
- **SPDX Tools**: License scanning and SBOM generation

---

*For questions about this changelog, contact support@lcc.dev*
