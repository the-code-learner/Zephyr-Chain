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

FIFTH safety-gated physical GH–Fly rerun — real h1 Fly signer receipt recovery.
Historical first signed attempt 48541414713: all 4 Noise peers authenticated, 3 GH V2 h1 signed QC hashes identical, Fly d failed h1 due wrongly requiring GH c's local nonvoting observer on Fly d; two GH h1 artifact barriers expired. Corrected source: scripts/v2-mixed-provider-network.py verified_signed_qc_for_host() requires observer on GH c only, Fly d has none, 18 adversarial local-observer tests green, source security workflow 48552740537 SUCCESS.
Reviewed Cloudflare Zephyr Worker OIDC/controller/Fly API modules exactly source-compatible, current deployed Worker version e64c9ef0-900b-45a2-b3a9-f5224aa794ce and Zephyr-only D1 approved version gate aligned after checking previous Fly cleanup HTTP404 and zero active Zephyr jobs. All four signer identities must be physically separate GitHub a,b,c and Fly d; require all FOUR genuine signed votes in two linked V2 QC snapshots, fifth independent verifier, and guaranteed Fly app GET404 cleanup. GH+Fly still ONE administrative operator; mainnet NO-GO. CORTEX modules and Worker deployment unmodified.
