Zephyr Chain V2 P0 ONE-SHOT physical multi-provider laboratory
Target: three separate GitHub Actions VM P-256 signing processes, plus one actual Fly Machine P-256 signer started by the source/run-pinned Cloudflare Worker OIDC path.
Fly is restricted to Zephyr-owned prefix, one active app, max 660 seconds, auto_destroy; repo has no Fly/Cloudflare secrets.
GitHub workflow: .github/workflows/v2-mixed-gh-fly-live.yml
Operator: experimental devnet only, CORTEX not modified, mainnet NO-GO.
Gate: Cloudflare Worker version 9cf5ecbf-4a44-4681-9de7-a832e1b13bdc, D1 id=1 approved exact.
Acceptance: 4 separate VMs and four real P-256 votes on two parent-linked V2 QCs independently verified by fifth GH runner; cleanup Fly API GET404.
Previous source commit: 2a1e74202332a32f4ec7cda73407fa94c1cfc26b.

SECOND physical GH+Fly V2 lab attempt after Zephyr-only public OIDC gateway service binding deployed. The CORTEX worker remains private, private auth callback secret required. New actual run source and run-bound GH OIDC. Gates: 9cf5ecbf-4a44-4681-9de7-a832e1b13bdc, gateway 93105bfd-bc81-4b99-ba62-6589c091c7b6, one Zephyr Fly app MAX, forced GET404 cleanup. Baseline GH a/b/c + Fly d real 4/4 signed V2 QCs h1,h2 and fifth independent crypto proof; no mainnet.

THIRD controlled Zephyr Fly OIDC run to diagnose issuer claim format only as boolean comparisons, never raw JWT. Prior attempts 0 Fly apps and failclosed due unsupported OIDC crypto claim. Gateway separate, CORTEX private, Fly version gate on. No production authorization.

FOURTH controlled Zephyr Fly OIDC test with Cloudflare runtime-compatible manual-JWKS redirect policy, gate version 5dde273b-d822-4efc-8def-512f910c714e, gateway 93105bfd-bc81-4b99-ba62-6589c091c7b6, original CORTEX private. Must prove true Fly P-256 signer share, 4-of-4 two-height signed QC and GET404 cleanup, never claim mainnet GO. No permanent credentials in GH.
