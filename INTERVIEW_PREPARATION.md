# ToolBridge: Technical Interview Preparation & Defense Guide

**Audience:** Software Engineers & Engineering Managers evaluating Backend, Distributed Systems, and AI Infrastructure competencies.  
**Project:** ToolBridge — Enterprise Model Context Protocol (MCP) Gateway  
**Tech Stack:** Python 3.12, MCP Official Python SDK v2.3.0, FastAPI, AnyIO / asyncio, SQLModel, SQLAlchemy Async, SQLite (WAL) / asyncpg, sqlparse, Streamlit.

---

## 1. The 60-Second Elevator Pitch

> *"ToolBridge is a Python-based reverse proxy and security gateway for the Model Context Protocol (MCP). In agentic AI systems, connecting LLMs directly to arbitrary tools creates security vulnerabilities, governance chaos, and lifecycle crashes. ToolBridge solves this by acting as a two-sided gateway: it presents a unified, namespaced downstream MCP server to AI applications like Claude Desktop or TermiCode, while managing multiple isolated upstream tool servers over standard I/O in the background.*
>
> *I designed it with defense-in-depth: constant-time API key verification, role-based access control, pre-flight JSONSchema validation caching, AST-based read-only SQL parsing paired with database-level read-only transactions, a sandboxed filesystem jail, secret-sanitized audit trails, and an AnyIO task-ownership architecture that eliminates async cancellation scope leaks. It's backed by 209 passing automated tests."*

---

## 2. Core Protocol Concepts Explained

### 2.1 What is the Model Context Protocol (MCP)?
MCP is an open standard created by Anthropic that standardizes how AI applications discover, inspect, and execute capabilities exposed by external servers. Instead of writing custom integration code for every tool or database, an AI application speaks a uniform JSON-RPC 2.0 protocol over standard I/O (`stdio`) or HTTP/Server-Sent Events (SSE) to request tools, read resources, or consume prompts.

### 2.2 What is the Two-Sided Gateway / Reverse Proxy Pattern?
Standard MCP implementations connect one AI client to one tool server directly. ToolBridge is **two-sided**:
- **Downstream Facing:** Implements `mcp.server.lowlevel.Server`. Downstream AI agents connect to ToolBridge as if it were a single MCP server.
- **Upstream Facing:** Implements `mcp.client.session.ClientSession`. ToolBridge connects to multiple external MCP servers (Filesystem, PostgreSQL, GitHub) as a client, aggregates their capabilities, namespaces their tools (`filesystem__read_file`, `postgres__list_tables`), and proxies calls safely.

---

## 3. Engineering Decisions & Architectural Trade-Offs

### 3.1 Why keep the tool catalog in-memory rather than in a database?
- **Decision:** `ServerRegistry` stores tool definitions and schemas in an in-memory dictionary.
- **Justification:** Upstream tool servers are dynamic. When an upstream server starts up, reconnects, or issues a `tools/list_changed` notification, its tool definitions can change. Caching tools in an external database creates cache invalidation headaches and state desynchronization. In-memory storage guarantees that the gateway only advertises tools that are currently live and ready on connected upstreams.

### 3.2 Why AST SQL parsing if the database user can be made read-only?
- **Decision:** Implemented `SQLSecurityGuard` using `sqlparse` AST parsing in addition to `PostgresBackend`'s `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`.
- **Justification:** **Defense-in-depth.** Relying solely on database user permissions is vulnerable to misconfiguration (e.g., an operator pointing the gateway to a database with elevated privileges). The AST parser catches malicious or dangerous statements (`DROP`, `ALTER`, `TRUNCATE`, `PRAGMA`, stacked semicolon injection, or `PG_SLEEP` DoS attacks) at the gateway boundary before any network packet is sent to the database. Conversely, relying solely on an AST parser is vulnerable to novel parser bypasses; pairing both guarantees airtight security.

### 3.3 Why dedicated worker tasks in `MCPClientManager`?
- **Decision:** Each connected upstream server is owned by exactly one long-lived `asyncio.Task` (`_run_upstream_worker`).
- **Justification:** Official MCP client sessions use AnyIO cancellation scopes internally. If a coroutine enters an AnyIO cancellation scope in Task A (e.g. during connection setup) and later attempts to close or exit it from Task B (e.g. during a shutdown call), AnyIO raises: `IllegalWorkerState: Attempted to exit cancel scope in a different task`. By confining the session lifecycle to a single owner task and communicating via `asyncio.Event`, cancellation scopes are entered and exited within the exact same task context.

### 3.4 Why compile and cache JSONSchema validators?
- **Decision:** `ToolRouter` compiles `jsonschema.validators.validator_for(schema)` once per tool and stores the validator in `self._validators`.
- **Justification:** Under high request volume, compiling JSON schemas on every tool call creates significant CPU overhead and garbage collection pressure. Caching compiled validators reduces argument validation from several milliseconds to sub-millisecond speeds.

---

## 4. Top 10 Technical Interview Questions & Battle-Tested Answers

### Q1: "How do you prevent tool name collisions when aggregating multiple MCP servers?"
**Answer:**  
*"We implement deterministic tool namespacing in `client/discovery.py`. When an upstream server registers (e.g., server ID `filesystem`), every tool it publishes is prefixed with `<server_id>__<tool_name>` (e.g., `filesystem__read_file`). The double underscore serves as our routing delimiter. When an AI client sends a tool invocation request, the router parses the prefix to identify the target upstream session, verifies the tool exists, strips the namespace, and proxies the raw tool name to the target upstream."*

---

### Q2: "How does ToolBridge handle an upstream MCP server that hangs or crashes?"
**Answer:**  
*"In `client/manager.py:call_tool`, we wrap the upstream call in `asyncio.wait_for(session.call_tool(...), timeout=30.0)`. If a timeout occurs, we do three things:
1. We immediately dispatch an MCP `CancelledNotification` to the upstream server per the MCP protocol specification so it halts execution.
2. We increment a consecutive failure counter (`worker.timeout_failures`).
3. If an upstream server experiences 3 consecutive timeouts, the manager marks its status as `DEGRADED` and initiates an asynchronous connection recycle in the background, ensuring a rogue upstream cannot hang the gateway indefinitely."*

---

### Q3: "What prevents timing attacks on your API key authentication?"
**Answer:**  
*"In `api/auth.py`, we validate keys using `hmac.compare_digest`. Python's standard `==` operator performs early string termination, which leaks timing information based on how many leading characters match. Furthermore, our authentication loop iterates through all candidate roles without early `break` statements, ensuring that verification takes constant time regardless of whether a key is valid or invalid."*

---

### Q4: "How do you protect against SQL injection and data mutation in the database upstream?"
**Answer:**  
*"We enforce a multi-layered defense in `security/guards/sql.py`:
1. **Unicode Normalization:** We apply NFKC normalization to prevent homoglyph or multi-byte encoding bypasses.
2. **Single-Statement AST Parsing:** We use `sqlparse` to verify that the query contains exactly one statement and that its statement type is `SELECT` or `UNKNOWN` (for common table expressions). Semicolons and stacked queries are strictly forbidden.
3. **Keyword & Function Blocklist:** We recursively inspect AST tokens to block data mutations (`INSERT`, `UPDATE`, `DELETE`), DDL (`DROP`, `ALTER`), database administration functions (`PG_SLEEP`, `PG_READ_FILE`), and SQLite pragma/attach operations.
4. **Read-Only Transactions:** In `PostgresBackend`, every connection executes `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY` and server-level statement timeouts."*

---

### Q5: "How does your Filesystem Guard prevent directory traversal and symlink escape attacks?"
**Answer:**  
*"In `security/guards/filesystem.py`, we implement `FilesystemGuard`:
1. We canonicalize both the sandbox root and the target path using Python's `Path.resolve()`.
2. We assert that the resolved target path is relative to the sandbox root (`target.relative_to(sandbox_root)`).
3. We explicitly reject null bytes (`\0`) to prevent C-string truncation attacks.
4. We check all path components against Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1-9`, `LPT1-9`).
5. By default, symlinks pointing outside the sandbox root are detected and rejected via `os.path.islink` checks on all path components."*

---

### Q6: "Why did you choose SQLite with WAL mode, and what are its limits in production?"
**Answer:**  
*"For single-instance deployments and local development, SQLite with Write-Ahead Logging (`PRAGMA journal_mode=WAL;`) is fast, self-contained, and supports concurrent async readers without blocking writers. We also set `PRAGMA busy_timeout=5000;` to avoid immediate lock errors under concurrent writes.
However, in production cloud deployments across multiple container replicas, SQLite cannot scale horizontally because it is a single-node file database. For distributed multi-tenant deployments, we support PostgreSQL via `asyncpg` for durable shared audit persistence."*

---

### Q7: "What happens if an API client floods ToolBridge with tool calls?"
**Answer:**  
*"In `security/rate_limiter.py`, we implement a high-performance in-memory `SlidingWindowRateLimiter`. Each caller ID has an associated `collections.deque` storing request timestamps. On each request, timestamps older than 60 seconds are popped from the left in $O(1)$ time. If the remaining count exceeds the threshold (e.g. 60 requests/minute), we compute the retry-after duration and raise a `RateLimitExceededError`, which FastAPI maps to an HTTP 429 Too Many Requests response with a `Retry-After` header."*

---

### Q8: "How do you protect sensitive credentials from appearing in logs and audit trails?"
**Answer:**  
*"In `security/sanitizer.py`, we implement `SecretSanitizer`. Before any audit record is persisted or logged, the payload passes through recursive dictionary and string sanitizers. We use optimized regexes to detect and redact Authorization Bearer tokens, GitHub personal access tokens (`ghp_*`, `github_pat_*`), OpenAI/Anthropic keys (`sk-*`), AWS access keys (`AKIA*`), and passwords embedded in database DSN strings (`postgres://user:password@host`). We also sanitize dictionary keys matching `password`, `token`, `secret`, or `api_key`."*

---

### Q9: "Why does the downstream MCP gateway communicate over standard I/O instead of HTTP/SSE?"
**Answer:**  
*"Standard I/O (`stdio`) is the primary transport supported by desktop AI applications like Claude Desktop and CLI tools like TermiCode. It allows the AI application to spawn ToolBridge as a managed local subprocess without needing open network ports, TLS certificates, or network proxy configurations. However, all logging must be strictly routed to `sys.stderr` so that standard output (`sys.stdout`) remains clean for JSON-RPC message frames."*

---

### Q10: "If you were given two weeks to rebuild this system for production, what would you change first?"
**Answer:**  
*"I would tackle four key items outlined in our Rebuild Roadmap:
1. **Eliminate the Dashboard Bypass:** Remove the in-process execution fallback in Streamlit so 100% of tool calls go through the FastAPI gateway router.
2. **Remove Default Fallback Secrets:** Enforce strict fail-fast validation in the CLI entrypoint if API keys are missing, and remove the DOM secret injection script in non-production HTML.
3. **True Distributed State:** Replace the in-memory sliding-window rate limiter with a Redis-backed sliding window using sorted sets, and back audit storage with managed PostgreSQL.
4. **Decouple Health Probes:** Separate process liveness (`/health/live`) from upstream readiness (`/health/ready`), ensuring load balancers return HTTP 503 if all upstream servers are disconnected."*
