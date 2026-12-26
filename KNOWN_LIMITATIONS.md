# Known Limitations

Aegis-Prep performs heuristic, single-pass static pattern matching using the Python 3.11+ standard library. It is not an audit, certification, or runtime verification engine. Below is a concrete list of known static-analysis blind spots and intentional trade-offs in v0.1.2. Bypasses listed here are out of scope for security advisories (file a regular GitHub Issue instead).

## Global Scope & File Coverage

- **Unsupported formats**: `docker-compose.yml`, Kubernetes / Helm manifests, CloudFormation, Pulumi, `.mts`, and `.vue` files are not parsed. `.tf.json` files are not parsed and halt IaC questions (`AP-11`–`AP-14`, `AP-20`, `AP-25`, `AP-26`).
- **Size and line limits**: Files larger than 2 MiB are skipped (`skipped_large_files_count`). Lines longer than 20,000 characters are truncated for general regex scans (`truncated_lines_count`; high-confidence provider key patterns are checked past column 20,000, and any truncation or unreadable file halts `AP-04`).
- **Excluded directories**: Standard vendor/build directories (`.git`, `node_modules`, `.venv`, `dist`, `build`, `coverage`, etc.) are skipped during traversal (`excluded_dirs_count` and `excluded_dir_names` are reported in `scan_facts.json` and the HTML Scope & Limitations banner).
- **Production vs. non-production paths**: `scripts/`, `tools/`, `templates/`, `out/`, and `sandbox/` are treated as production code because many repositories deploy production code from those paths. Conversely, singular directory names (`eval/`, `doc/`, `sample/`, `mock/`, `benchmark/`) are treated as non-production to stay conservative.
- **Unreachable code & control flow**: Literal `if False:` / `if 0:` / `if None:` branches in Python are skipped, but runtime-false branches (`if 1 == 2:`), uncalled helper functions, and dead code in JS/TS are still counted.
- **Cross-file dataflow**: Reassigned variables (e.g., `k = os.environ["API_KEY"]` followed later by `k = "literal"` or values constructed across functions/modules) are not tracked via interprocedural dataflow analysis.
- **Git trust boundary**: Default scans never invoke `git` and do not check working-tree dirtiness or `.gitignore`. Passing `--trust-git` enables hardened `git` checks, but `clean`/`smudge` filters in a target repo's `.git/config` could still run, so use `--trust-git` only on trusted repositories.

## Secret Masking (`--include-snippets` & `AP-04`)

- **Limited pattern set**: `aegis_prep/redactor.py` masks a finite set of provider key formats, PEM blocks, connection strings, CLI flags, env fallbacks, and secret-named assignments. It is not a substitute for dedicated secret scanners such as Gitleaks or TruffleHog.
- **Default vs. `--include-snippets`**: Default output omits all source code snippets from both HTML and `scan_facts.json`. When `--include-snippets` is enabled, unusual secret formats or multi-line non-PEM credentials on adjacent lines may remain unmasked; review before sharing.

## Question-Specific Limitations

- **`AP-02` (Enterprise AI Cloud Endpoints)**: Detects direct commercial LLM SDK imports and literal commercial API hostnames, but does not resolve runtime URLs loaded from environment variables or reverse proxies.
- **`AP-03` (Detected Third-Party SDKs)**: Matches only against Aegis-Prep's built-in known-SDK catalog across `requirements.txt`, `pyproject.toml`, and `package.json`. Unclassified packages are counted (`unclassified_manifest_packages_count`) rather than mapped to vendors, and non-code SaaS vendors are out of scope.
- **`AP-04` (Secret Hygiene)**: Checks for environment/secrets-manager lookups and absence of matched hardcoded credential patterns across scanned files; cannot prove credentials are absent from excluded directories (`build/`, `node_modules/`), runtime secrets, or Git history.
- **`AP-07` (MCP `inputSchema`)**: Structurally valid but permissive schemas such as `{ type: "object" }` (with no properties) or `z.any()` are counted as non-empty schemas.
- **`AP-08` (MCP Tool Annotations)**: A tool declaring contradictory annotations (`readOnlyHint: true` and `destructiveHint: true` together) still counts as having boolean annotations; per the MCP specification, hints are advisory only and not runtime enforcement.
- **`AP-09` (Dangerous Execution Patterns)**: Always halts as `ANDON_STOP`. Enumerated patterns are checked as reference only and cannot prove the absence of obfuscated or indirect execution.
- **`AP-11` / `AP-12` / `AP-13` / `AP-14` / `AP-20` / `AP-25` / `AP-26` (Terraform IaC)**: Evaluates static `resource` blocks in `.tf` files only. Terraform `for_each`, remote modules, workspaces, provider defaults, and runtime cloud console overrides are not evaluated.
- **`AP-17` / `AP-18` (Dockerfile / Containerfile)**: Evaluates static `FROM`, `COPY --from=`, `RUN --mount=...,from=`, `ARG` defaults, and final-stage `USER` directives. Runtime `docker run --user root`, Kubernetes `securityContext`, and build-time `--build-arg` overrides are not evaluated.
- **`AP-20` (Network Security Groups)**: Only inline `ingress` blocks inside `aws_security_group` are used as positive evidence; if any standalone rule resource (such as `aws_security_group_rule` or `aws_vpc_security_group_ingress_rule`) exists anywhere in the repository, `AP-20` halts as `ANDON_STOP` even if the rule is restrictive.
- **`AP-21` (JWT / OAuth2 Authentication)**: Verifies static call patterns and literal/module-constant options on `jwt.decode` and applied `OAuth2PasswordBearer` / `HTTPBearer` schemes, but cannot confirm every HTTP route enforces authentication or uses strong signing keys.
- **`AP-22` (RBAC)**: Only names containing `require_role`, `require_permission`, `check_role`, `rolechecker`, or `enforce_rbac` are recognized (resolved to a non-trivial production definition or known authorization library); Django's `permission_required`, Flask-Security's `roles_required`, casbin's `enforcer.enforce(...)`, and similar framework-specific guards are not recognized and halt as `ANDON_STOP`, and internal authorization logic or route coverage cannot be verified statically.
