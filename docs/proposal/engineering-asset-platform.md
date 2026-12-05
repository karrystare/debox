# Asset storage, search and interactive development

[Design proposal](design-proposal.md)

**Source material:** [Page 3](Pages/Page%203.md)

Treat the engineering workspace as a file-backed project catalog. Asset records and notes are local state under the debox state directory and are protected by the dedicated backup flow. Source code of components and projects stays in its own repositories and is registered by reference, so Git history comes from those repositories. Use SQLite as a rebuildable index. Keep execution optional for each asset.

## Asset layout and manifest

An asset owns a manifest, overview, design, docs, code, tests, examples and benchmarks as applicable. The following source example shows a component requiring a host application.

```yaml
id: component-hmac-auth
name: HMAC Authentication Middleware
type: component

description: >
  Reusable request authentication and
  replay protection for internal APIs.

status: active
maturity: validated

domains:
  - security
  - api-engineering

languages:
  - rust
  - python

tags:
  - authentication
  - middleware
  - replay-protection

execution:
  standalone: false
  requires_host: true

development:
  working_directory: .
  runtime: rust
  build: cargo build
  test: cargo test

interfaces:
  - SecretProvider
  - NonceStore
  - RequestContext

relationships:
  - type: implements
    target: design-zero-trust-api

  - type: depends_on
    target: component-secret-provider

  - type: used_by
    target: project-api-gateway

documentation:
  overview: README.md
  design: design/architecture.md
  integration: docs/integration.md
```

Proposed import behavior. Validate paths and asset ID uniqueness while indexing. Flag unresolved relationships and retain them for later repair. Indexing imported files must never run project build, test or setup commands.

| Content | Recommended storage |
| --- | --- |
| Asset metadata | YAML in local state + rebuildable SQLite index (backed up locally) |
| Source code | Its own Git repository, referenced by path |
| Ideas and knowledge | Markdown in local state (backed up locally) |
| Architecture diagrams | Mermaid, PlantUML, SVG |
| Development notebooks | Jupyter notebook files |
| Relationships | SQLite, optionally mirrored in asset manifests |
| Search index | SQLite FTS5 |
| Analytical datasets | Parquet |
| Analytical processing | DuckDB |
| Credentials | Separate secure vault |
| Execution history | SQLite |
| Generated outputs | Filesystem + artifact registry |

## Unified search

Start with SQLite FTS5 and indexed fields. Add source and interface filters, related asset traversal and saved queries. Consider semantic retrieval once keyword search limitations can be measured.

| Feature | Description |
| --- | --- |
| Full-text search | Search notes, descriptions and documentation. |
| Source search | Search code across registered projects. |
| Tag search | Discover assets by technical domain. |
| Type filtering | Filter components, ideas, designs and other assets. |
| Maturity filtering | Find implementations ready for reuse. |
| Technology filtering | Discover assets using particular technologies. |
| Interface search | Find components implementing a required interface. |
| Dependency search | Find components depending on a library or service. |
| Relationship search | Traverse related assets and projects. |
| Error search | Locate previous technical problems and resolutions. |
| Benchmark search | Find earlier performance investigations. |
| Global command palette | Launch tools and open engineering assets. |
| Saved searches | Retain frequently used search filters. |
| Semantic search | Optionally search by meaning rather than exact keywords. |

## Interactive assets

An asset declares the actions it offers. A queue capacity simulator, for example, can accept arrival rate, worker count and service rate, show whether backlog grows or drains, and save the input scenario with its result.

| Interaction mode | Example |
| --- | --- |
| Read | Technical documentation |
| Edit | Architecture document |
| Explore | Dependency graph |
| Calculate | Capacity planning model |
| Simulate | Distributed job scheduler |
| Configure | Deployment template |
| Execute | Standalone Python script |
| Test | Reusable middleware component |
| Benchmark | Serialization library |
| Debug | Prototype implementation |
| Render | Architecture diagram |
| Preview | Generated report or web interface |
| Launch | Docker Compose reference environment |
| Integrate | Component requiring a host system |
| Transform | Jupyter data notebook |

| Interactive asset | What it allows you to investigate |
| --- | --- |
| ETL dependency simulator | Scheduling and critical path optimization |
| Cache hierarchy simulator | Cache hit ratio and source database load |
| Connection pool simulator | Connection saturation under concurrent requests |
| Retry policy simulator | Retry storms and recovery behavior |
| Rate limiting simulator | Token bucket and sliding window behavior |
| State machine simulator | Valid and invalid state transitions |
| Partition sizing calculator | Partition counts and storage distribution |
| Consistent hashing simulator | Key distribution and node changes |
| Incremental loading simulator | Watermarks, late records and checkpoint behavior |
| CDC simulator | Insert, update, delete and replay correctness |
| Storage cost model | Retention, compression and replication costs |
| Pipeline failure simulator | Recovery time and backlog accumulation |
| Distributed lock laboratory | Lock expiration and concurrency behavior |
| Schema evolution explorer | Compatibility across schema versions |
| Data skew simulator | Uneven partition workload |
| Query fan-out calculator | Downstream load caused by a request |
| Security policy playground | Authorization policy evaluation |
| Data contract playground | Test candidate schemas and validation rules |
| Reconciliation playground | Experiment with comparison algorithms |
| Architecture playground | Modify workload assumptions and inspect capacity |

## AI-assisted development

Build context from selected requirements, decisions, interface definitions, tests and related assets in ordinary files. Proposed export contract. Show the file list, chosen revision and exclusions. Exclude credentials and private datasets by default. Separate context assembly from task execution.

| Feature | Description |
| --- | --- |
| Context builder | Assemble relevant requirements, designs and source files. |
| Agent instruction files | Describe coding standards and project boundaries. |
| Task specification | Define individual development tasks with acceptance criteria. |
| Context export | Produce a structured context package for a coding agent. |
| Related asset retrieval | Find reusable components before starting development. |
| Architecture context | Include design decisions and system constraints. |
| Test context | Provide expected behaviors and existing test scenarios. |
| Change review | Review changes against requirements and contracts. |
| Design critique | Generate alternative approaches and potential failure modes. |
| Adversarial review | Challenge assumptions and identify correctness issues. |
| Documentation synchronization | Identify documentation affected by source changes. |
| Experiment analysis | Help interpret benchmark and simulation results. |
| Knowledge extraction | Capture reusable lessons after development. |
| Component discovery | Suggest extracting generic logic from an implementation. |

## Technology options

These are candidates from the workspace discussion. The delivery roadmap determines when each becomes relevant.

| Layer | Technology |
| --- | --- |
| Portal frontend | React + TypeScript |
| Local backend | FastAPI |
| Control state | SQLite |
| Search | SQLite FTS5 |
| Secret management | OS keyring + optional encrypted vault |
| Asset storage | Filesystem |
| Asset metadata | YAML |
| Knowledge documents | Markdown |
| Architecture diagrams | Mermaid + PlantUML |
| Source version control | Git |
| Development IDE | VS Code or code-server |
| Analytical environment | JupyterLab |
| Analytical compute | DuckDB |
| Data processing | PyArrow |
| Dataset storage | Parquet |
| Graph analysis | NetworkX |
| Graph visualization | Cytoscape.js or React Flow |
| Interactive charts | Plotly or ECharts |
| Local execution | Python subprocesses |
| Runtime isolation | uv + virtual environments |
| Laboratory environments | Docker Compose |
| High-performance modules | Optional Rust |
| AI development | External coding agents with workspace context |
