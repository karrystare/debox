# Design review and failure scenarios

[Design proposal](design-proposal.md)

**Source material:** [Page 1](Pages/Page%201.md), [Page 2](Pages/Page%202.md), [Page 3](Pages/Page%203.md)

Use this review to choose defaults and define acceptance criteria. The alternatives and decisions here are proposals for the documentation stage.

## Delivery alternatives

**Connector-first** gets a real Oracle workflow and contract feedback early. **Workspace-first** gets useful asset capture and search before integrations. **Parallel foundations** advance both but increase coordination over storage and identifiers. The proposed roadmap is connector-first with early file conventions for assets, then a thin registry once useful assets exist.

## Reuse and interoperability

Use established tools for execution where they already work. Concentrate custom code on portable contracts, local state, reusable workflows and project context.

| Requirement | Existing technology |
| --- | --- |
| Database connection management | SQLAlchemy and native drivers |
| SQL parsing and translation | SQLGlot |
| Data quality | Great Expectations, Soda |
| Schema migration | Alembic, Flyway, Liquibase |
| Data catalog | DataHub, OpenMetadata |
| Data lineage | OpenLineage |
| Data ingestion | Airbyte, dlt |
| CDC | Debezium |
| Local analytics | DuckDB |
| Orchestration | Airflow, Dagster, Prefect |
| Synthetic data | Faker |
| Performance testing | Locust, k6, native database utilities |

| Component | Requirement |
| --- | --- |
| README | Purpose, prerequisites and examples |
| Input | Documented parameters and expected types |
| Dependencies | Minimal, isolated dependencies |
| Permissions | Required and optional privileges |
| Safety | Execution safety classification |
| Output | Standardized result format |
| Errors | Actionable error messages |
| Testing | At least one repeatable test |
| Compatibility | Known tested database/runtime versions |
| Limitations | Explicit unsupported scenarios |

## Failure scenarios from the source

Keep failures and unsupported observations discoverable. Verify visible coverage, completeness and correctness independently of the process exit status.

| Safety tier | Description | Example |
| --- | --- | --- |
| S0 | Local-only operations | Parse SQL, inspect local schema |
| S1 | Metadata read | Collect visible tables |
| S2 | Bounded data read | Sample 1,000 rows |
| S3 | Potentially expensive read | Full-table reconciliation |
| S4 | State-changing operation | Create table, load data |
| S5 | Destructive operation | Drop table, delete data |

| Apparent success | Hidden failure |
| --- | --- |
| Connection succeeds | Required table permissions are missing. |
| Metadata is collected | Some objects are invisible to the account. |
| Row counts match | Individual values differ. |
| Checksums match | Canonicalization omitted important differences. |
| Incremental load succeeds | Late-arriving records are lost. |
| CDC consumer catches up | Delete events were not handled. |
| Pipeline retries successfully | The destination contains duplicates. |
| Schema is compatible | Numeric precision was silently reduced. |
| Benchmark reports fast processing | Output is incomplete or incorrect. |
| Backup is successful | Nobody has verified restoration. |

| Missing capability | Additional script | Purpose |
| --- | --- | --- |
| Consistent reads | `test_snapshot_consistency` | Verify data does not change inconsistently during extraction. |
| Isolation semantics | `test_transaction_isolation` | Demonstrate anomalies at different isolation levels. |
| Deadlock recovery | `test_deadlock_retry` | Verify safe retry behavior after deadlocks. |
| Read replica lag | `check_replica_lag` | Detect stale data from read replicas. |
| Watermark correctness | `test_watermark_boundary` | Test records arriving at identical watermark values. |
| Watermark recovery | `test_checkpoint_atomicity` | Verify checkpoints advance only after durable output. |
| Historical correction | `detect_historical_changes` | Identify changes outside normal incremental windows. |
| Financial accuracy | `test_decimal_roundtrip` | Detect rounding and precision loss across engines. |
| Time handling | `test_timezone_roundtrip` | Detect time-zone and daylight-saving conversion errors. |
| Null semantics | `test_null_roundtrip` | Verify null and empty value handling across systems. |
| Unicode handling | `test_unicode_roundtrip` | Detect encoding and character corruption. |
| Schema consistency | `test_schema_roundtrip` | Verify logical schema survives export and import. |
| Deterministic hashing | `test_canonical_hash` | Ensure equivalent values produce equivalent hashes. |
| Incomplete visibility | `check_catalog_coverage` | Identify limitations of the metadata inventory. |
| SQL injection prevention | `test_parameter_binding` | Verify safe query construction. |
| Credential leakage | `test_secret_redaction` | Verify secrets do not appear in logs or reports. |
| Cancellation | `test_query_cancellation` | Verify query timeouts stop or safely dispose of work. |
| Resource management | `test_resource_cleanup` | Verify connections, cursors and files are released. |
| Memory exhaustion | `test_memory_limit` | Verify graceful behavior with limited memory. |
| Atomic files | `test_atomic_file_write` | Prevent partial files from being exposed to readers. |
| Recovery | `test_backup_restore` | Validate recoverability, not just backup creation. |
| Environment drift | `compare_environments` | Compare versions, configuration and capabilities. |
| Provenance | `generate_provenance_manifest` | Record source, parameters, versions and output integrity. |
| Reproducibility | `generate_execution_manifest` | Record everything required to understand an execution. |
| Test data privacy | `validate_synthetic_dataset` | Detect accidental inclusion of real sensitive data. |
| Migration readiness | `validate_cutover_readiness` | Verify migration prerequisites and reconciliation. |
| Disaster recovery | `simulate_recovery_window` | Estimate restoration and backlog recovery time. |
| Metric correctness | `validate_metric_definition` | Validate consistent business metric calculations. |
| Analytical modeling | `validate_fact_grain` | Detect duplicate fact grain and unintended joins. |
| Dimension modeling | `validate_scd_intervals` | Detect overlapping or missing dimension validity intervals. |
| Join correctness | `detect_join_fanout` | Identify unexpected row multiplication after joins. |
| Aggregation correctness | `detect_double_counting` | Identify repeated aggregation of the same business facts. |
| Dependency coverage | `validate_lineage_coverage` | Identify objects for which lineage is unknown. |
| Cost control | `check_query_budget` | Enforce supported scan limits or execution budgets. |
| Change management | `generate_change_evidence` | Produce before-and-after evidence for review. |
| Data ownership | `check_missing_owners` | Detect datasets without assigned owners. |
| Data lifecycle | `check_retention_violations` | Identify datasets exceeding approved retention. |

| Challenge | Potential problem | Proposed resolution |
| --- | --- | --- |
| Central dependency | All scripts stop working when the vault is unavailable. | Every adapter must also accept explicit connection configuration. |
| Credential concentration | One stolen vault could expose multiple systems. | OS keyring, authenticated encryption and external secret references. |
| Secret leakage | Notebook outputs or logs expose decrypted credentials. | Secret redaction and non-printable secret wrappers. |
| Cache correctness | Old source data appears current. | Manifests, watermarks, expiry and visible freshness indicators. |
| Cache authorization | Data extracted using one identity is reused under another. | Bind cached data to project and authorization scope. |
| Data confidentiality | Sensitive production data persists locally. | Classification, retention and organization-approved storage. |
| Concurrency | Multiple notebook kernels write into one database file. | Per-workspace DuckDB ownership and immutable Parquet publication. |
| Notebook reproducibility | Cells execute out of order and produce inconsistent results. | Restart-and-run-all tests and exportable transformation recipes. |
| Registry corruption | The central SQLite registry becomes unavailable. | Versioned migrations, backups and integrity checks. |
| Disk exhaustion | Large extracts accumulate indefinitely. | Quotas, size estimation and retention management. |
| Dependency explosion | Every supported technology requires installing another driver. | Isolated optional dependency groups. |
| Plugin complexity | The framework becomes harder to develop than the actual scripts. | Begin with a small adapter protocol and ordinary Python functions. |
| Enterprise restrictions | Docker, external libraries or local data storage are prohibited. | Standalone scripts and approved offline installations. |
| Knowledge maintenance | Technical notes become outdated. | Include tested version, date and verification status. |
| Artifact leakage | Project exports accidentally contain credentials or sensitive data. | Sanitized exports and manifest-based inclusion. |
| Scope explosion | The toolbox becomes a data platform development project. | No mandatory server, distributed execution or custom notebook engine. |

| Utility | Description |
| --- | --- |
| `vault_doctor` | Validate vault configuration and key accessibility. |
| `registry_doctor` | Check SQLite integrity and schema compatibility. |
| `workspace_doctor` | Detect missing datasets and inconsistent manifests. |
| `cache_audit` | Identify stale, invalid or unauthorized cache entries. |
| `cache_prune` | Clean eligible expired cache entries. |
| `disk_budget_check` | Estimate disk requirements before extraction. |
| `notebook_strip_outputs` | Remove saved notebook outputs before sharing. |
| `notebook_reproduce` | Execute a notebook from a clean kernel. |
| `notebook_export_recipe` | Export selected transformations into reusable code. |
| `notebook_scan_secrets` | Identify accidental secrets in notebook files. |
| `artifact_scan_sensitive` | Detect potentially sensitive content before export. |
| `workspace_sanitize` | Prepare a sanitized workspace package. |
| `adapter_test_contract` | Verify adapter implementations against common requirements. |
| `adapter_check_dependencies` | Identify missing platform-specific dependencies. |
| `manifest_rebuild` | Reconstruct registry information from existing manifests. |
| `registry_backup_verify` | Verify that registry backups are recoverable. |
| `toolbox_doctor` | Run a consolidated health assessment of the toolbox. |

| Risk | Resolution |
| --- | --- |
| Rebuilding VS Code | Integrate an existing IDE. |
| Rebuilding Notion | Keep documentation in Markdown with structured metadata. |
| Rebuilding GitHub | Use Git repositories and expose their existing history. |
| Excessive metadata entry | Require only minimal information when capturing an idea. |
| Duplicated source code | Register existing repositories by reference rather than copying them. |
| Assets becoming outdated | Track last verification date, compatibility and maturity. |
| SQLite becoming a single point of failure | Make the index rebuildable from files. |
| Fragile project references | Use stable asset IDs instead of relying solely on absolute paths. |
| Incompatible runtimes | Isolate dependencies for each development project. |
| Untrusted project commands | Require approval before executing imported tasks. |
| Coding agents accessing credentials | Keep the vault outside normal project context and restrict secret access. |
| Experiments modifying real systems | Default experiments to synthetic data and disposable environments. |
| Excessive background services | Launch development environments only when needed. |
| Sensitive data leaving an employer | Separate generic personal assets from employer-specific assets. |
| Spending more time maintaining the workspace than using it | Build features only after a real recurring need appears. |

## Proposed acceptance scenarios

- A source timeout after writing output leaves no complete version in the registry. A retry creates a separate attempt.

- Scope or schema changes invalidate cached extracts and clearly explain the miss.

- Imported mapping rows with ambiguous keys enter review and cannot generate an approved migration.

- A completed dataset missing from SQLite is rediscovered from its manifest after index rebuild.

- An imported asset with embedded build commands can be searched without running those commands.

- An exported notebook or context bundle excludes secrets and links to reproducible input versions.

- A verified backup restored into an empty state directory recovers profiles, registries, mapping projects, workspaces and asset records. Profiles report that secrets must be re-bound.

- A fresh checkout contains no initialized state, and CI fails if a state file is committed.

## Decisions to revisit

Compare a VS Code extension and local portal after observing actual search workflows. Validate the second connector against the hardest observed type and catalog differences. Revisit scheduler ownership after CLI cancellation, retry and run history have consistent contracts.
