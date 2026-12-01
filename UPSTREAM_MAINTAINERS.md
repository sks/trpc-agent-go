# Upstream Maintainer Philosophy & PR Playbook (`trpc-group/trpc-agent-go`)

This document captures how the core maintainers of [`trpc-group/trpc-agent-go`](https://github.com/trpc-group/trpc-agent-go) think about architecture, compatibility, and code quality—distilled from our merged PRs, multi-round review threads (`#2128`, `#2508`, `#2616`, `#2736`), and recent upstream design commits (`#2319`, `#2683`, `#2687`, `#2722`, `#2741`, `#2758`, `#2778`, `#2780`, `#2782`, `#2793`, `#2808`, `#2821`).

Use this guide before designing or opening any pull request against `trpc-group/trpc-agent-go` so that future contributions align with maintainer expectations on the first review pass.

---

## 1. Core Architectural Tenets of the Maintainers

### 1.1 Explicit Capability Interfaces Over Silent Fallback or Degradation
- **How maintainers think (`bytethm`, `liuzengh`):**
  The framework never silently drops or degrades structured provider state when crossing model or protocol boundaries. When a new cross-cutting behavior is needed across adapters, the maintainers introduce an **optional capability interface** in `model` (such as `model.ProviderHistoryConsumer`, `model.ProviderActionCompleter`, `model.ProviderDataProjector`, `model.ProviderDataRequestProjector`) and a shared internal helper package (such as `internal/providerdata/responseshistory`).
- **Case study (`#2736` vs `#2778` & `#2782`):**
  - Our PR `#2736` proposed degrading foreign `Message.ProviderData` to ordinary history at the three framework request boundaries (`llmflow.generateContentSeq`, `graph.executeModel`, `graph.generateModelStream`).
  - Upstream solved `#2735` differently in `#2778` and `#2782`: adapters that know how to project completed history from another protocol explicitly implement `ProviderHistoryConsumer` (`SupportsProviderHistory(protocol string) bool`) and use `internal/providerdata/responseshistory` to validate item completion status, pair `tool_search_call` / `tool_search_output` items, preserve `url_citation` annotations, and reject unsupported citations before HTTP. Adapters that do **not** implement `ProviderHistoryConsumer` keep the strict producer check in upstream.
- **Rule for future upstream PRs:**
  - Do **not** propose blanket "best-effort stripping" at framework boundaries.
  - If an adapter (e.g., `model/anthropic` or `model/bedrock`) needs to consume history from another protocol, implement `model.ProviderHistoryConsumer` on that adapter using `internal/providerdata/responseshistory` (following `#2782` in `model/gemini/provider_history.go`).
  - Keep graceful request-boundary degradation (`providerdata.DegradeHistory`) as a **fork-only safety net** in `sks/trpc-agent-go` so production sessions switching to non-consumer adapters never hard-fail.

### 1.2 Strict Go Value Contracts: `==` Comparability, Anonymous Embedding, and Go 1.21 JSON Shape
- **How maintainers think (`goodliu`, `Flash-LHR`, `Rememorio`):**
  Exported value structs in `model` (especially `model.Usage`) have strict compile-time and serialization contracts that are enforced by dedicated contract tests (`model/usage_accounting_test.go`).
- **Three non-negotiable rules for `model.Usage` and core structs (learned from `#2616` and `#2793`):**
  1. **Comparability (`==`):** Never add a `map`, `slice`, or `func` field to a comparable exported struct like `model.Usage`. Callers and internal packages compare `withoutTiming == model.Usage{}`, `delta == (model.Usage{})`, and `out == (model.Usage{})`.
  2. **No custom `MarshalJSON` / `UnmarshalJSON` on embeddable structs:** Never define `MarshalJSON()` or `UnmarshalJSON()` on `model.Usage`. When an external consumer anonymously embeds `model.Usage` in an envelope struct (`type envelope struct { model.Usage; RequestID string }`), Go promotes `Usage.MarshalJSON` to `envelope`, silently discarding `RequestID` (`TestUsageJSON_AnonymousEmbedding`).
  3. **Go 1.21 `omitempty` behavior (`ROOT_GO_VERSION: "1.21"`):** The root module targets Go 1.21, where `encoding/json` `omitempty` does **not** omit a zero-valued non-pointer struct (and `omitzero` does not exist). If a new optional struct field on `Usage` must be omitted from default JSON payloads (`Usage{}`, `Response{Usage: &Usage{}}`, `llm.response`), make it a **pointer to a comparable struct** (e.g., `CostDetails *CostDetails `json:"cost_details,omitempty"``, matching `TimingInfo *TimingInfo `json:"timing_info,omitempty"``) and deep-copy it in `Response.Clone()`.

### 1.3 Cross-Package Lifecycle & Stateful Span Completeness
- **How maintainers think (`goodliu`, `Flash-LHR`):**
  Adding a field to `model` is incomplete unless it is wired through every lifecycle boundary that clones, aggregates, or streams that value.
- **Checklist whenever a field is added to `model.Usage`, `model.Message`, or `model.Response`:**
  - `model.Response.Clone()` / `internal/state/statecopy` / `internal/providerdata.CloneMessage`: Does cloning preserve and isolate the field?
  - `internal/tracecapture/capture.go`: Does `traceStepUsage` retain usage when only the new field is set, and does `addUsage` aggregate/sum it across multi-step execution traces?
  - `internal/responseusage/timing.go`: Does `usageOnlyHasTimingInfo` normalize zero-valued pointers before comparing `withoutTiming == model.Usage{}`?
  - `internal/telemetry/trace.go` (`ChatTraceState`): Streaming chat spans are stateful (`#2808`, `#2793`). If an early streaming chunk sets an attribute and a later token-bearing snapshot (e.g., an `AfterModel` callback replacement) clears it, `ChatTraceState` must emit an explicit reset (`0` or `""`), whereas trailing `nil`, empty, or timing-only chunks must preserve the earlier snapshot.

### 1.4 Cross-Backend Parity in `memory/*` and `session/*`
- **How maintainers think (`Rememorio`, `WineChord`):**
  Every storage backend (`inmemory`, `redis`, `postgres`, `mysql`, `sqlite`, `gorm`, `pgvector`, `mysqlvec`, `sqlitevec`) must implement the **exact same state machine, option surface, and error semantics**.
- **Checklist for storage / memory PRs (learned from `#2128`, `#2319`, `#2535`):**
  - **ID Rotation State Machine (`#2319`):** `UpdateMemory` must require an active source (rejecting tombstones even from hard-delete services sharing a table), separate same-ID in-place updates (`RowsAffected > 0`) from transactional ID rotation (`rotateMemory`), reject active target conflicts without mutating either record or `UpdateResult`, revive soft-deleted target tombstones in soft-delete mode (preserving the target's original `CreatedAt`), delete stale target tombstones before insert in hard-delete mode, and retain a source tombstone in soft-delete mode.
  - **Atomic Capacity Enforcement (`#2535`):** Compute canonical `memoryID` first, check if an active row with that ID already exists, and enforce `WithMemoryLimit` inside the transaction only when creating a *new* active entry (so idempotent overwrites at full capacity succeed and soft-deleted tombstones do not consume active capacity).
  - **Dialect Portability:** Never use SQLite/Postgres-only DDL like `CREATE INDEX IF NOT EXISTS` in shared SQL/GORM code (MySQL rejects it); check `migrator.HasIndex` and quote identifiers through the dialector (`QuoteTo`) so reserved table names like `"order"` work; cap generated index names at 63 bytes with a deterministic hash suffix.
  - **Init & Shutdown Lifecycle:** Apply the 30-second init deadline before opening/resolving the DB client (covering ping + migration), and close owned `dbClient` handles if `initDB` fails during `NewService` (`WithDB` caller-injected handles are not closed).
  - **Option Parity:** Include `WithCustomTool`, `WithToolExposed` / `WithToolHidden` (where `WithToolExposed(name, false)` hides auto-mode defaults), and `WithDisableAutoMemoryOnExternalContext`.

### 1.5 Wire-Fidelity Without Breaking Historical `any` Types
- **How maintainers think (`Rememorio`):**
  When fixing precision loss (such as 64-bit integers above $2^{53}$ in JSON Schema bounds or tool arguments in `#2508` and `#2782`), preserve exact tokens on the targeted fields **without** changing the dynamic Go types of existing untyped `any` fields.
- **Lessons from `#2508`:**
  - Switching a `map[string]any` decoder to `decoder.UseNumber()` turns *all* numbers into `json.Number`. For public `any` fields (`Schema.Default`, `Schema.Enum`, `Schema.AdditionalProperties`), convert `json.Number` back to `float64` (`legacyJSONValue`) so existing callers doing `.(float64)` type assertions do not break.
  - For `Schema.UnmarshalJSON`, decode `Minimum`, `Maximum`, `ExclusiveMinimum`, and `ExclusiveMaximum` via `json.RawMessage` (not `any`, which hops through `float64`) and reject quoted numeric strings (`trimmed[0] == '"'` or `_, ok := value.(string)`).
  - **Stainless SDK caveat (`anthropic-sdk-go`, `openai-go`):** Stainless's custom reflection encoder (`internal/apijson`) inspects `reflect.Kind()` before `json.Number`, so it serializes `json.Number` (kind `reflect.String`) as a **quoted string** (`"50"` instead of `50`). Convert `json.Number` leaves to `json.RawMessage` before handing maps to `anthropic-sdk-go` or `openai-go` struct params.

---

## 2. Pre-PR Technical & CI Gate Checklist

Before pushing or opening a PR to `trpc-group/trpc-agent-go`, verify every item below:

1. **Cyclomatic Complexity (`gocyclo <= 20`):**
   - `.golangci.yml` enforces a hard `gocyclo` threshold of `20`.
   - When adding branches to existing functions like `appendUsageAttributes` or `validateValueAgainstSchema`, extract a focused helper (e.g., `appendCostDetailsAttributes`) so the parent function's complexity does not cross `20`.
2. **Security Linter (`gosec`):**
   - Cap input string lengths (e.g., `maxJSONNumberTokenLen = 1024`) before calling `big.Rat.SetString` (`G113` / CVE-2022-23772).
   - Redact passwords in DSN log/print helpers (`url.Parse` + `u.User.Password()`).
3. **Codecov Patch Coverage (`codecov/patch >= 85%`) & Project Coverage:**
   - Every PR must achieve at least **85% patch coverage** in the module where its tests run.
   - Note that `test/` is a separate Go module: unit tests in `test/openairesponses` do **not** count toward root-module Codecov patch coverage for `graph/` or `internal/flow/llmflow/`. Always add direct unit tests in the owning package's `*_test.go`.
4. **Multi-Module & External Consumer Checks (`prc.yml`):**
   - The repo has 73+ Go modules (`model/anthropic`, `model/gemini`, `model/openai/sdkv3`, `memory/gorm`, `storage/gorm`, `examples/*`, `test`, `openclaw`, etc.).
   - Submodules without a `replace` directive in CI's `check-external-consumers` job are tested against the **published** root module version (`v1.12.0` or `v1.13.0-beta.*`). A submodule PR cannot reference a brand-new exported symbol from the root module until that root symbol is released and tagged, unless the PR is root-only or includes the local `replace` in `examples/*/go.mod`.
5. **Godoc & Bilingual Documentation:**
   - Every exported type, function, method, and constant must have a Godoc comment starting with the exact declared identifier name.
   - Any user-visible feature or option change must update both `docs/mkdocs/en/` and `docs/mkdocs/zh/` (and relevant `examples/*/README.md`).

---

## 3. How `sks/trpc-agent-go` Keeps the "Best of Both Worlds"

In our fork (`sks/trpc-agent-go`), we combine upstream's clean capability architecture with production-hardened resilience for Genie and StackGen:

| Capability | Upstream (`trpc-group/main`) | `sks/trpc-agent-go` ("Best of Both Worlds") |
| --- | --- | --- |
| **Cross-Model `ProviderData` History** | `model.ProviderHistoryConsumer` + `internal/providerdata/responseshistory` (`#2778`, `#2782`): Responses, Chat Completions, and Gemini replay completed `"openai.responses"` records; non-consumer adapters fail closed at `ValidateHistory`. | Uses `providerdata.DegradeHistory` at request boundaries: adapters implementing `ProviderHistoryConsumer` (Responses, Chat Completions, Gemini, Failover, Hedge) get full native/projected replay, **and** non-consumer adapters (Anthropic, Bedrock, custom models) gracefully degrade foreign records to ordinary history while pruning orphaned provider-action tool results (`tool_search_call` / `tool_search_output`). |
| **OpenAI Responses Streaming & Steering** | HTTP/SSE Responses adapter with native/keyword/semantic tool search (`#2687`, `#2741`, `#2783`, `#2785`) and `CrossModelReasoningPolicy` (`#2778`). | Retains all upstream HTTP/SSE + tool-search + cross-model reasoning policy features **plus** opt-in WebSocket transport (`WithWebSocket`, `WithSteerSessionCallback` in `ws.go`) wired with `tools *toolPlan`. |
| **Langfuse Usage & Cost Telemetry** | `PromptCacheAccounting` (`Inclusive` / `Exclusive`) + stateful `ChatTraceState` total/cache reset (`#2793`, `#2808`). | Combines upstream `PromptCacheAccounting` + `ChatTraceState` with comparable `Usage.CostDetails *CostDetails` (`#2616`), `appendCostDetailsAttributes` span reset/preservation, `tracecapture` cost aggregation, and fork `AttributeRewriter` / identity options. |
| **Tool JSON Schema Fidelity** | `AnyOf` type-array preservation (`#2683`). | Combines `#2683` `AnyOf` with `#2508` 64-bit numeric bounds (`Minimum`, `Maximum`, `ExclusiveMinimum`, `ExclusiveMaximum` via `json.RawMessage`, `big.Rat` sanitization including on `AnyOf`, `preserveOpenAIJSONNumbers`) **and** fork `tool.NormalizeSchema` (`#51`, `#52`, `#53`). |
| **GORM Storage & Memory** | `storage/gorm` merged on `main`; unified SQL `UpdateMemory` ID rotation semantics (`#2319`). | Includes `memory/gorm` (`#2128`) updated with `#2319` transactional ID rotation (`updateInPlace` + `rotateMemory`), tombstone revival, and `v1.12.0` module alignment. |
