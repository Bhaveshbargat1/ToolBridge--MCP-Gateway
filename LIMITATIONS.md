# ToolBridge Enterprise MCP Gateway — Known Limitations & Operational Boundaries

> [!NOTE]
> This document details the technical boundaries, architectural constraints, and operational limitations of ToolBridge v1.0.0.

---

## 1. Upstream Server Process Management

- **STDIO Child Process Model:**
  Default upstream servers (`filesystem`, `postgres`, `github`) run as local child processes over STDIO (`TransportType.STDIO`). If an upstream server experiences an unhandled segmentation fault or terminates abruptly, ToolBridge catches the broken pipe and attempts reconnection upon subsequent tool calls.
- **Resource Isolation:**
  Child processes share the host OS resources. In multi-tenant environments, upstream servers should be deployed as isolated microservices or containerized daemons.

---

## 2. In-Memory State & Clustering

- **Rate Limiting Scope:**
  The default sliding-window rate limiter stores counters in memory. In multi-instance deployments behind a load balancer, rate limits are enforced per gateway instance rather than globally across the cluster.
- **Client Session Context:**
  Active SSE streams are bound to the specific ToolBridge instance handling the TCP connection.

---

## 3. Database & Audit Storage Scale

- **SQLite Audit Log Default:**
  By default, ToolBridge logs audit events to a local SQLite database (`toolbridge.db`) with Write-Ahead Logging (WAL) enabled. While suitable for single-node installations and development, enterprise throughput exceeding thousands of concurrent operations per second should configure the PostgreSQL storage adapter (`toolbridge[postgres]`).

---

## 4. SQL Guard AST Parser Coverage

- **Query Complexity Boundaries:**
  The SQL Guard utilizes `sqlparse` AST tokenization to ensure read queries do not mutate state. Extremely esoteric dialect-specific constructs (such as custom PostgreSQL C extensions or user-defined functions with side-effects) may not be parsed as mutating statements by general AST parsers. Sensitive tables must always have strict database-level grants assigned.
