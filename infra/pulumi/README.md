# Ordinality Pulumi Setup Checklist

Everything is scaffolded locally—only installation, sign-in, and first import remain.

## 1. Install Pulumi CLI (Windows)
```powershell
winget install Pulumi.Pulumi
```

## 2. Sign in & install dependencies
```powershell
cd infra/pulumi
pulumi login
npm install
pulumi stack init dev
```

## 3. Adopt the existing SpannerCG free instance (no recreation)
```powershell
pulumi import gcp:spanner/instance:Instance spannercg-free ordinality-spannercg/spannercg-free
pulumi preview
```

## 4. Optional: Enable billing safety budget & ESC secrets
```powershell
pulumi config set billingAccountId 0128D6-5A1E26-C741E7
pulumi up

# Create ESC environment for Stitch Loop + SpannerCG secrets:
pulumi env init ordinality/dev
pulumi env set ordinality/dev --file esc/ordinality-dev.yaml
```

Then run the tracked Stitch Loop sync runner locally with ESC secrets (use `--dry-run` to validate without publishing, or `--update` to publish to Stitch):
```powershell
pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py --dry-run
pulumi env run ordinality/dev -- python3 scripts/stitch_loop_sync.py --update
```

For offline local verification without live SpannerCG credentials, supply a pre-fetched status JSON file:
```powershell
python3 scripts/stitch_loop_sync.py --dry-run --spannercg-json path/to/spannercg-status.json --telemetry-out telemetry.json
```

`infra/pulumi/esc/ordinality-dev.yaml` defines these ESC environment variables consumed by `scripts/stitch_loop_sync.py`:
- `SPANNERCG_PROJECT` (`ordinality-spannercg`), `SPANNERCG_INSTANCE` (`spannercg-free`), `SPANNERCG_REPO_ID` (`Ordinality-Labs/ordinality`), and `SPANNERCG_IGNORE_FILE` (`.spannercgignore`): used by `scripts/stitch_loop_sync.py` (and SpannerCG repository indexing) to apply the tracked `.spannercgignore` exclusions (mirroring `.ignore` plus SpannerCG-only non-code exclusions so bundles, vectors, fixtures, lockfiles, and generated audit payloads are skipped), query SpannerCG status (including `files`/`nodes`/`edges` and `references_resolved_pct`), and pass the validated status block to `scripts/automation/stitch_snapshot.py`.
- `SPANNERCG_API_URL`: HTTPS endpoint queried by `scripts/stitch_loop_sync.py` for live SpannerCG status checks (replace the placeholder URL in `infra/pulumi/esc/ordinality-dev.yaml` before running live `--dry-run` or `--update` locally; in CI, `.github/workflows/stitch-loop-sync.yml` resolves `secrets.SPANNERCG_API_URL || vars.SPANNERCG_API_URL` for both static-secret and GCP OIDC auth modes).
- `STITCH_API_KEY`: used only by `scripts/stitch_loop_sync.py --update` when publishing the compact `ordinality.stitch.snapshot.v1` payload to Stitch (redacted from all logs/telemetry and stripped from subprocess environments). `scripts/automation/stitch_snapshot.py` remains strictly offline-only and never reads, logs, or embeds credentials.

Automated post-merge syncs on `main`, daily freshness checks, and manual runs are handled by `.github/workflows/stitch-loop-sync.yml`.
