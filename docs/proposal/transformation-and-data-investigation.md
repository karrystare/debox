# Transformation, data exploration and mapping

[Design proposal](design-proposal.md)

**Source material:** [Page 2](Pages/Page%202.md)

Use DuckDB and JupyterLab for manual investigation. Save useful transformations as versioned recipes that can run again against selected dataset versions.

## Extraction manager and cache

Use a uniform extraction definition across databases, files, APIs and object storage. Cache eligibility depends on connection identity and authorization scope, normalized parameters, source version or watermark, output schema and extractor version. Provide TTL and explicit refresh when a source version is unavailable.

Proposed cache behavior. A permission or classification change invalidates reuse. Return the reused version ID and reason. Exclude staged, expired and integrity-failing versions from eligible results.

| Utility | Description |
| --- | --- |
| `extract` | Execute a registered or ad hoc extraction. |
| `extract_batch` | Run multiple extraction definitions. |
| `extract_cached` | Reuse an eligible existing extraction. |
| `extract_refresh` | Force a fresh extraction. |
| `extract_incremental` | Fetch changes after a checkpoint. |
| `extract_preview` | Retrieve a limited sample. |
| `extract_resume` | Resume an interrupted extraction. |
| `extract_status` | Inspect extraction progress. |
| `extract_cancel` | Cancel a supported running extraction. |
| `extract_schedule` | Schedule recurring extraction. |
| `extract_history` | Display previous extraction executions. |
| `extract_estimate` | Estimate volume and execution time. |
| `extract_validate` | Verify extracted output completeness. |
| `extract_register` | Save a reusable extraction definition. |
| `extract_compare` | Compare two extraction definitions or results. |

## Interactive transformations

Promote notebook logic to a recipe with explicit input IDs, parameters, SQL or code revision, output schema and validation results. Pass the same definition to the CLI for repeatable execution.

| Utility | Description |
| --- | --- |
| `transform_sql` | Execute SQL against registered local datasets. |
| `transform_python` | Apply Python transformations to bounded batches. |
| `transform_arrow` | Perform Arrow-native processing. |
| `transform_join` | Join datasets from heterogeneous sources. |
| `transform_union` | Combine datasets with schema alignment. |
| `transform_filter` | Create a filtered dataset. |
| `transform_cast` | Apply explicit data type conversions. |
| `transform_clean` | Normalize whitespace, nulls and common formatting issues. |
| `transform_deduplicate` | Deduplicate with explicit precedence rules. |
| `transform_lookup` | Apply reference or lookup mappings. |
| `transform_pivot` | Generate pivoted datasets. |
| `transform_unpivot` | Convert wide tables into long structures. |
| `transform_aggregate` | Generate grouped summaries. |
| `transform_window` | Apply analytical window functions. |
| `transform_flatten` | Normalize nested data structures. |
| `transform_split_columns` | Split composite fields. |
| `transform_merge_columns` | Build composite fields. |
| `transform_normalize_dates` | Normalize date and timestamp values. |
| `transform_normalize_currency` | Normalize financial decimal representations. |
| `transform_fuzzy_match` | Find approximate text matches for review. |
| `transform_hash` | Generate canonical fingerprints. |
| `transform_pipeline` | Execute a saved sequence of transformations. |
| `transform_save_recipe` | Persist a reusable transformation definition. |
| `transform_replay` | Reapply a recipe against refreshed datasets. |

## Data explorer

Show a bounded preview, schema and descriptive statistics together. Carry the inspected version, sampling method and filters into saved reports.

| Utility | Description |
| --- | --- |
| `explore_dataset` | Generate an interactive dataset overview. |
| `explore_schema` | Inspect data types and logical structure. |
| `explore_distribution` | Visualize field distributions. |
| `explore_nulls` | Display missing-value summaries. |
| `explore_duplicates` | Inspect duplicated records. |
| `explore_correlations` | Identify relationships between numeric columns. |
| `explore_time_series` | Inspect time-based changes and gaps. |
| `explore_outliers` | Identify unusual observations. |
| `explore_group` | Explore groups and aggregate statistics. |
| `explore_relationships` | Discover candidate join keys. |
| `explore_join_impact` | Measure how a join changes record counts. |
| `explore_sample` | Inspect deterministic samples. |
| `explore_changes` | Inspect differences between dataset versions. |
| `explore_column_values` | Inspect common values and frequencies. |
| `explore_generate_report` | Generate a standalone HTML profiling report. |

## Manual mapping studio

For a customer migration, map CLIENT_NO to customer_id directly, trim CLIENT_NM into full_name, parse DOB into birth_date and review the lookup from BRANCH_CD to branch_id. Keep CUSTOMER_GRP visible as unmapped until a decision is recorded.

The mapping studio is delivered in milestone 3 with reconciliation, so migrations have an approval gate from the start. Mapping projects and revisions are local state, backed up with the dedicated backup flow.

Proposed review model. Version field rules and value lookups together. Import spreadsheet review as a draft, report conflicts and unmapped values, and generate executable SQL or Python from an approved revision.

| Utility | Description |
| --- | --- |
| `mapping_create` | Create a source-to-target mapping project. |
| `mapping_suggest_columns` | Suggest mappings using names and compatible data types. |
| `mapping_suggest_values` | Suggest value mappings based on observed distributions. |
| `mapping_apply` | Apply approved field and value mappings. |
| `mapping_validate` | Check mapping completeness and correctness. |
| `mapping_find_unmapped` | Identify unmapped source fields or values. |
| `mapping_find_conflicts` | Detect conflicting mapping rules. |
| `mapping_compare` | Compare mapping definitions. |
| `mapping_generate_sql` | Generate SQL from approved mappings. |
| `mapping_generate_python` | Generate Python transformations. |
| `mapping_export_excel` | Export mappings for business review. |
| `mapping_import_excel` | Import reviewed mappings. |
| `mapping_track_approval` | Track mapping review status locally. |
| `mapping_generate_report` | Produce coverage and exception summaries. |

## Files and artifact registry

Give generated reports, exports, diagrams and logs a stable reference, origin run and retention policy. Record checksums for portable bundles and review attachments before export.

| Utility | Description |
| --- | --- |
| `file_inventory` | Inventory files with sizes and modification dates. |
| `file_search` | Find files using names, patterns or metadata. |
| `file_find_duplicates` | Identify identical files using fingerprints. |
| `file_compare_directory` | Compare two directory structures. |
| `file_sync_directory` | Synchronize directories using explicit rules. |
| `file_batch_rename` | Rename files using configurable patterns. |
| `file_batch_move` | Move selected files into organized locations. |
| `file_batch_copy` | Copy files with optional integrity verification. |
| `file_detect_format` | Identify likely actual file types. |
| `file_detect_encoding` | Inspect text encoding. |
| `file_detect_corruption` | Validate supported file formats. |
| `file_extract_archive` | Safely extract supported archives. |
| `file_create_archive` | Package selected files. |
| `file_find_large` | Locate unusually large files. |
| `file_find_stale` | Identify files exceeding a configured age. |
| `file_cleanup_temp` | Clean expired temporary files. |
| `file_watch_directory` | Detect file creation and modification. |
| `file_wait_complete` | Wait for a completion signal or stable file state. |
| `file_atomic_publish` | Publish completed files without exposing partial output. |
| `file_generate_manifest` | Generate a file inventory with integrity metadata. |

| Utility | Description |
| --- | --- |
| `artifact_register` | Register a generated artifact. |
| `artifact_search` | Find previous outputs. |
| `artifact_get` | Retrieve an artifact by identifier. |
| `artifact_tag` | Add classification and project information. |
| `artifact_link_execution` | Link an output to the execution that created it. |
| `artifact_link_dataset` | Link reports to underlying datasets. |
| `artifact_version` | Maintain historical versions. |
| `artifact_verify` | Verify file integrity. |
| `artifact_bundle` | Package related artifacts together. |
| `artifact_export` | Export a selected artifact collection. |
| `artifact_retention` | Apply configured retention rules. |
| `artifact_cleanup` | Remove eligible expired artifacts. |
