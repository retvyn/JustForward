# ADR-001: Multi-Dialect Drizzle Schema with Static SQLite Typing & Parity Guard

- **Status**: Accepted
- **Context**: JustForward supports SQLite (default single-container), MySQL 8+, and PostgreSQL from a single codebase (`drizzle/schema.ts` + runtime DDL in `server/dbSchema.ts`). Previously, dynamic dialect switching returned `: any` from every column/table builder, erasing static types for all 35 tables and 56 inferred models.
- **Decision**:
  1. Keep runtime dialect selection in `drizzle/schema.ts`, while typing builder helpers with canonical Drizzle `SQLite*BuilderInitial` return types so all exported tables, columns, and `$inferSelect`/`$inferInsert` types are strongly typed across `server/` and tRPC.
  2. Enforce 100% table and column parity between `drizzle/schema.ts` and `server/dbSchema.ts` in `scripts/check-repo-hygiene.mjs` on every test/CI run.
- **Consequences**: Catches nonexistent column writes (such as `server/tunnelManualProbe.ts`) and nullability bugs (`server/_core/trpc.ts`) at compile time without sacrificing zero-config multi-DB support.
