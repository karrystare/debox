# Storage, platform and integration catalog

[Design proposal](design-proposal.md)

**Source material:** [Page 1](Pages/Page%201.md), [Page 2](Pages/Page%202.md)

Use this catalog to scope adapters and integration labs. Prioritize an engine or service when a concrete workflow needs it. Each adapter should document a setup path, native semantics, supported operations and fixture coverage.

## Technology coverage

The coverage tiers describe candidate platforms and their corresponding engineering use cases.

| Database | Connection and setup | Native metadata source |
| --- | --- | --- |
| Oracle | `oracledb`, SQL, ODBC | `ALL_*`, `USER_*`, `DBA_*`, `DBMS_METADATA` |
| PostgreSQL | `psycopg`, SQL | `pg_catalog`, `information_schema` |
| SQL Server | `pyodbc`, T-SQL | `sys.*`, `INFORMATION_SCHEMA` |
| MySQL | MySQL Connector/Python | `information_schema`, `performance_schema` |
| MariaDB | MariaDB connector | Native information and system schemas |
| SQLite | `sqlite3` | `sqlite_schema`, `PRAGMA` |
| DuckDB | `duckdb` | `information_schema`, native metadata functions |

| Platform | Main utility scope |
| --- | --- |
| Snowflake | Metadata, warehouses, roles, stages, query history and loading. |
| BigQuery | Projects, datasets, IAM, partitioning, jobs and scan estimation. |
| Amazon Redshift | Tables, distribution, sort keys, loading and query diagnostics. |
| Azure Synapse | SQL pools, external tables and distributed query diagnostics. |
| Microsoft Fabric | Lakehouses, warehouses and workspace metadata. |
| Databricks | Unity Catalog, SQL warehouses, tables and job metadata. |
| ClickHouse | Parts, partitions, table engines and query performance. |
| StarRocks | Catalogs, materialized views, partitions and distribution. |
| Apache Doris | Analytical tables, partitions, ingestion and query profiling. |
| Trino | Catalogs, schemas, connector metadata and federated queries. |

| Platform | Main utility scope |
| --- | --- |
| MongoDB | Collections, indexes, schema sampling and aggregation. |
| Redis | Key metadata, TTL, memory usage and data structures. |
| Cassandra | Keyspaces, tables, partition keys and cluster metadata. |
| ScyllaDB | CQL metadata, partition diagnostics and ingestion. |
| DynamoDB | Table definitions, indexes, capacity and item sampling. |
| Elasticsearch | Index mappings, document counts and cluster metadata. |
| OpenSearch | Index definitions, mappings and ingestion diagnostics. |
| Neo4j | Nodes, relationships, graph schema and constraints. |
| InfluxDB | Time-series metadata and time-range queries. |
| TimescaleDB | Hypertables, chunks and continuous aggregates. |
| IBM Db2 | Legacy enterprise database extraction and catalog collection. |
| Teradata | Warehouse metadata, DDL and migration assessment. |
| Microsoft Access | Table definitions, file limitations and legacy data extraction. |

| Technology | Main utility scope |
| --- | --- |
| Amazon S3 | Bucket permissions, inventory, transfer and object metadata. |
| MinIO | Local S3-compatible development and testing. |
| Azure Blob Storage / ADLS | Container and filesystem access, transfer and metadata. |
| Google Cloud Storage | Bucket operations and object inventory. |
| HDFS | Filesystem access, storage inventory and file health. |
| Apache Iceberg | Metadata, snapshots, schema evolution and maintenance. |
| Delta Lake | Transaction history, table versions and maintenance. |
| Apache Hudi | Commit timelines, changes and table inspection. |
| Apache Polaris | Catalog authentication and namespace/table discovery. |
| Project Nessie | Catalog references, branches and commits. |
| Hive Metastore | Database, table and partition metadata. |

| Technology | Main utility scope |
| --- | --- |
| Apache Spark | JDBC reads, transformations, partitioning and execution diagnostics. |
| PySpark | Minimal Python-based distributed processing examples. |
| DuckDB | Local analytical SQL and cross-file processing. |
| PyArrow | Record batches, schemas and interoperability. |
| Apache Flink | Streaming transformations, state and checkpoint examples. |
| dbt | Transformation models, tests, manifests and lineage. |
| DataFusion | Rust-native analytical execution examples. |

| Technology | Main utility scope |
| --- | --- |
| Apache Kafka | Producers, consumers, offsets and lag. |
| RabbitMQ | Exchanges, queues, acknowledgements and retry behavior. |
| Redis Streams | Consumer groups, pending entries and message replay. |
| Apache Pulsar | Topics, subscriptions and message consumption. |
| Debezium | CDC connector configuration and event interpretation. |
| Airbyte | Connector configuration, discovery and sync examples. |
| Airflow | DAGs, scheduling, backfills and execution metadata. |
| Dagster | Assets, dependencies and execution metadata. |
| Prefect | Flows, tasks and deployment examples. |
| Kubernetes | Batch jobs, resource limits and service connectivity. |

## Files and serialization

Use portable Parquet for durable analytical outputs. Preserve schemas and record configuration for text exports, including delimiters, encodings and null handling.

| Script | Brief description | Priority |
| --- | --- | --- |
| `inspect_csv` | Detect delimiter, encoding, columns and malformed rows. | P0 |
| `inspect_parquet` | Inspect schema, compression, row groups and statistics. | P0 |
| `inspect_arrow` | Inspect Arrow schemas and record batches. | P0 |
| `inspect_avro` | Inspect Avro schema and embedded metadata. | P1 |
| `inspect_orc` | Inspect ORC schema and stripe information. | P1 |
| `inspect_excel` | List worksheets, dimensions and cell types. | P0 |
| `inspect_json` | Discover JSON structure and field types. | P0 |
| `inspect_xml` | Discover XML structure and namespaces. | P1 |
| `convert_csv_parquet` | Convert CSV to Parquet and vice versa. | P0 |
| `convert_json_parquet` | Convert JSON or NDJSON to Parquet. | P0 |
| `convert_excel_parquet` | Convert worksheet data into analytical files. | P0 |
| `convert_avro_parquet` | Convert Avro records to Parquet. | P1 |
| `convert_fixed_width` | Parse legacy fixed-width text files. | P1 |
| `detect_encoding` | Identify likely character encodings. | P0 |
| `normalize_encoding` | Convert files into a consistent encoding. | P0 |
| `split_large_file` | Split large datasets by rows or size. | P0 |
| `merge_files` | Merge compatible files with schema validation. | P0 |
| `compact_parquet` | Combine small Parquet files into larger files. | P0 |
| `repartition_dataset` | Reorganize files by partition keys. | P1 |
| `compress_file` | Apply supported compression formats. | P0 |
| `compare_compression` | Benchmark compression ratio and throughput. | P1 |
| `generate_file_checksum` | Generate integrity fingerprints. | P0 |
| `verify_file_manifest` | Verify expected files and checksums. | P0 |
| `query_local_files` | Execute SQL against local datasets using DuckDB. | P0 |
| `repair_malformed_csv` | Isolate or repair malformed records under explicit rules. | P1 |
| `generate_file_inventory` | Inventory files, sizes, modification times and formats. | P0 |

## Object storage

Proposed publication contract. Write to a unique version prefix and publish a manifest when the object list and checksums are complete. Keep retry and cleanup scoped to the run prefix.

| Script | Brief description | Priority |
| --- | --- | --- |
| `test_storage_connection` | Test authentication and endpoint connectivity. | P0 |
| `check_bucket_permissions` | Verify available list, read and write capabilities. | P0 |
| `list_buckets` | Inventory visible storage containers. | P0 |
| `list_objects` | List objects and prefixes. | P0 |
| `upload_object` | Upload a file or stream. | P0 |
| `download_object` | Download an object using bounded-memory streaming. | P0 |
| `multipart_upload` | Demonstrate large-object upload and failure recovery. | P1 |
| `copy_object` | Copy objects between locations. | P0 |
| `sync_prefix` | Synchronize two object storage prefixes. | P1 |
| `inspect_object_metadata` | Collect object size, version and content metadata. | P0 |
| `inspect_bucket_configuration` | Inspect visible lifecycle, versioning and encryption settings. | P1 |
| `generate_presigned_url` | Generate time-limited object access links. | P1 |
| `generate_storage_inventory` | Export a complete inventory of accessible objects. | P0 |
| `check_partition_layout` | Validate Hive-style partition organization. | P0 |
| `check_small_files` | Detect inefficient small-file accumulation. | P1 |
| `check_missing_objects` | Verify objects against a manifest. | P0 |
| `check_orphan_objects` | Identify potentially unreferenced objects. | P1 |
| `estimate_storage_cost` | Estimate cost using supplied pricing parameters. | P2 |
| `generate_lifecycle_policy` | Generate proposed retention and lifecycle rules. | P1 |
| `publish_dataset_manifest` | Publish dataset versions using a controlled commit protocol. | P1 |

## Lakehouse and table formats

Use the table format's metadata to track the version and partition state relevant to an investigation.

| Script | Brief description | Priority |
| --- | --- | --- |
| `test_catalog_connection` | Test connectivity to a lakehouse catalog. | P0 |
| `list_namespaces` | List available catalog namespaces. | P0 |
| `list_lakehouse_tables` | Inventory registered tables. | P0 |
| `create_lakehouse_table` | Demonstrate minimal table creation. | P0 |
| `inspect_table_metadata` | Collect table properties and metadata locations. | P0 |
| `inspect_table_schema` | Collect current and historical schema definitions. | P0 |
| `inspect_partition_spec` | Collect partition specifications and evolution. | P1 |
| `inspect_snapshots` | Examine historical table snapshots or versions. | P0 |
| `inspect_manifests` | Inspect metadata manifests where supported. | P1 |
| `inspect_data_files` | Inventory data files referenced by tables. | P1 |
| `inspect_delete_files` | Inspect delete files or equivalent change metadata. | P1 |
| `append_lakehouse_data` | Demonstrate append operations. | P0 |
| `merge_lakehouse_data` | Demonstrate supported upsert and merge operations. | P1 |
| `overwrite_partition` | Replace selected data partitions. | P1 |
| `query_time_travel` | Query a previous table version. | P0 |
| `evolve_schema` | Demonstrate intentional schema evolution. | P1 |
| `evolve_partition_spec` | Demonstrate partition evolution where supported. | P1 |
| `validate_schema_evolution` | Check whether planned changes are supported. | P1 |
| `compact_data_files` | Rewrite fragmented data files. | P1 |
| `compact_metadata` | Optimize fragmented metadata where supported. | P2 |
| `expire_snapshots` | Demonstrate controlled snapshot retention. | P1 |
| `check_orphan_files` | Detect files potentially outside active metadata. | P1 |
| `rollback_table_version` | Demonstrate supported snapshot or version rollback. | P1 |
| `inspect_catalog_references` | Inspect catalog branches or tags where supported. | P2 |
| `compare_lakehouse_snapshots` | Compare table contents and metadata between versions. | P1 |
| `validate_table_integrity` | Verify metadata and referenced object consistency. | P1 |

## Messaging and streaming

Use an isolated fixture to check delivery, replay, ordering and dead-letter behavior. Record whether offsets are committed before or after processing.

| Script | Brief description | Priority |
| --- | --- | --- |
| `test_broker_connection` | Verify broker connectivity and authentication. | P0 |
| `list_topics_queues` | Inventory accessible topics and queues. | P0 |
| `inspect_topic_config` | Inspect partitions, retention and replication settings. | P1 |
| `inspect_queue_config` | Inspect queue durability and delivery settings. | P1 |
| `produce_message` | Publish a minimal test message. | P0 |
| `consume_message` | Consume and decode a test message. | P0 |
| `produce_batch` | Demonstrate batched message production. | P0 |
| `consume_batch` | Demonstrate batched message consumption. | P0 |
| `inspect_consumer_groups` | Collect consumer group and offset information. | P0 |
| `check_consumer_lag` | Measure unprocessed event backlog. | P0 |
| `check_queue_depth` | Inspect pending and unacknowledged messages. | P0 |
| `test_acknowledgement` | Demonstrate acknowledgement and redelivery behavior. | P1 |
| `test_retry_policy` | Validate retry and backoff behavior. | P1 |
| `inspect_dead_letter_queue` | Inspect failed messages and failure metadata. | P1 |
| `replay_dead_letter_messages` | Perform controlled recovery of failed messages. | P1 |
| `test_message_ordering` | Verify ordering guarantees within supported boundaries. | P1 |
| `test_message_deduplication` | Demonstrate idempotent message consumption. | P1 |
| `test_schema_registry` | Test event schema registration and compatibility. | P1 |
| `stream_to_parquet` | Persist a bounded stream of events as analytical files. | P1 |
| `benchmark_broker` | Measure producer throughput, consumer throughput and latency. | P1 |
| `simulate_event_stream` | Generate configurable synthetic streaming workloads. | P0 |

## API and external acquisition

Database and API ingestion should publish compatible dataset manifests. Proposed API adapter contract. Record pagination mode, retry policy, rate limits and the last durable page or cursor. Filter credential-bearing headers and parameters out of logs and artifacts.

| Script | Brief description | Priority |
| --- | --- | --- |
| `test_http_endpoint` | Test endpoint availability and response behavior. | P0 |
| `test_api_authentication` | Validate API key, OAuth, JWT or HMAC authentication. | P0 |
| `test_mtls_connection` | Test mutual TLS authentication. | P1 |
| `fetch_rest_api` | Retrieve data from REST endpoints. | P0 |
| `fetch_graphql_api` | Execute GraphQL data queries. | P1 |
| `fetch_soap_api` | Retrieve data from legacy SOAP services. | P1 |
| `fetch_paginated_api` | Handle offset, cursor and token-based pagination. | P0 |
| `fetch_incremental_api` | Retrieve records changed since a checkpoint. | P0 |
| `fetch_parallel_api` | Retrieve independent resources concurrently. | P1 |
| `fetch_with_rate_limit` | Respect API request quotas and throttling. | P0 |
| `fetch_with_retry` | Implement bounded retries with backoff. | P0 |
| `validate_api_response` | Validate responses against an expected schema. | P0 |
| `infer_api_schema` | Infer a candidate schema from response samples. | P1 |
| `detect_api_schema_drift` | Detect changes to API response structures. | P1 |
| `download_large_response` | Stream large HTTP response bodies to disk. | P0 |
| `test_webhook_receiver` | Provide a minimal webhook receiver for ingestion tests. | P1 |
| `test_webhook_signature` | Validate webhook authenticity and integrity. | P1 |
| `test_sftp_connection` | Test SFTP authentication and file permissions. | P0 |
| `download_sftp_files` | Download files from an authorized remote server. | P0 |
| `upload_sftp_files` | Upload files using a controlled transfer process. | P0 |
| `sync_remote_directory` | Synchronize remote and local file inventories. | P1 |
| `generate_api_ingestion_manifest` | Track requests, extracted records, checkpoints and errors. | P1 |

| Utility | Description |
| --- | --- |
| `api_register` | Save a reusable API request definition. |
| `api_request` | Execute an HTTP request using vault credentials. |
| `api_preview` | Display a sanitized response preview. |
| `api_history` | Record request metadata and timings. |
| `api_collection` | Organize related requests into collections. |
| `api_environment` | Switch API environment configuration. |
| `api_extract_jsonpath` | Extract selected values from nested responses. |
| `api_flatten_response` | Convert nested responses to tabular data. |
| `api_paginate` | Retrieve all authorized pages with explicit limits. |
| `api_dump` | Persist responses into Parquet, JSON or DuckDB. |
| `api_compare_response` | Compare responses across environments. |
| `api_infer_contract` | Generate a candidate response schema. |
| `api_validate_contract` | Validate response structure. |
| `api_measure_latency` | Measure response duration. |
| `api_test_rate_limit` | Test approved request rate limits in a lab. |
| `api_generate_client` | Generate minimal client code. |
| `api_import_openapi` | Import request definitions from an OpenAPI specification. |
| `api_generate_curl` | Generate a sanitized curl example. |
| `api_generate_python` | Generate a reusable Python request example. |
| `api_mock_response` | Serve deterministic test responses. |
