# envguard Examples

Completely synthetic offline fixtures demonstrating `.env` validation, environment drift detection, schema evolution checks, and redacted template generation. All values are safe placeholders.

## Files

| File | Purpose |
|---|---|
| `.env.example` | Baseline documented environment template |
| `.env.staging.sample` | Valid staging sample matching `.env.schema.v1.yaml` |
| `.env.production.sample` | Production sample with intentional drift (`API_KEY` missing, extra `LOG_LEVEL`) |
| `.env.schema.v1.yaml` | Baseline typed schema (v1) |
| `.env.schema.v2.yaml` | Candidate typed schema (v2) with breaking and potentially breaking changes |

## Commands and Expected Exit Codes

1. Validate staging against `.env.example` and schema v1 (expected exit code: `0`):

```bash
envguard check --env examples/.env.staging.sample --example examples/.env.example --schema examples/.env.schema.v1.yaml
```

2. Detect drift between staging and production samples (expected exit code: `1`):

```bash
envguard drift --source examples/.env.staging.sample --target examples/.env.production.sample --schema examples/.env.schema.v1.yaml
```

3. Compare schema v1 vs v2 strictly to catch breaking and potentially breaking changes (expected exit code: `1`):

```bash
envguard schema-diff --old examples/.env.schema.v1.yaml --new examples/.env.schema.v2.yaml --strict
```

4. Generate a redacted `.env.example` template to stdout (expected exit code: `0`):

```bash
envguard generate-example --env examples/.env.staging.sample
```
