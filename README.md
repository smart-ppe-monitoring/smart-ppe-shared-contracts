# smart-ppe-shared-contracts

Shared TypeScript contracts, constants, Zod validation schemas, error codes, and security helpers (`@smart-ppe/common`) for the **Smart PPE Monitoring** Node.js microservices.

> Part of [`smart-ppe-monitoring`](https://github.com/smart-ppe-monitoring). See [`smart-ppe-infra`](https://github.com/smart-ppe-monitoring/smart-ppe-infra) ([Vietnamese overview](https://github.com/smart-ppe-monitoring/smart-ppe-infra/blob/develop/README.vi.md)) and [ADRs](https://github.com/smart-ppe-monitoring/smart-ppe-infra/tree/develop/docs/adr).

## Contents

- **Constants:** Centralized `PERMISSIONS`, `ROLES`, `ERROR_CODE`, Kafka topics (`ppe.catalog.updated`, `ppe.rules.updated`, `ppe.ai_model.deployed`, etc.), `rule-catalog.constant.ts`, and `DEFAULT_SAFETY_CONFIG`.
- **Validation Schemas:** Dynamic rule-code regex validation (`RULE_CODE_REGEX`), Kafka event schemas, and shared Zod helpers.
- **Shared Helpers:**
  - `url.helper.ts` — SSRF IPv4/IPv6 validation (including Teredo/benchmarking `2001::/23`).
  - `maintenance-guard.helper.ts` — Unified `FULL` / `READ_ONLY` maintenance mode evaluation.
  - `token-revocation.helper.ts` — Redis revocation timestamp checks across services.
  - `crypto.helper.ts`, `template.helper.ts`, `ip.helper.ts`, `date.helper.ts`, `pagination.helper.ts`.
- **Distribution Script:** `scripts/sync-common.mjs` synchronizes and verifies shared contract files across the 7 Node.js microservices (`pnpm run sync:common` / `--check`).

## Commands

```bash
pnpm install
pnpm exec tsc --noEmit
pnpm run build
pnpm test

# Sync or verify shared constants/helpers across sibling services
pnpm run sync:common
node scripts/sync-common.mjs --check
```
