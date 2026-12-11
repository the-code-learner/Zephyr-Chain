# Two live V3 OS processes exchange FIPS204 mutual peer identity evidence

**11 December 2026 | Localhost-only experimental source | MAINNET NO-GO**

Zephyr V3 is the ONLY future production protocol; V2 is isolated
nonproduction compatibility/testing during one-way migration (#302).
The repo's existing V3 cryptographic peer-auth (#306) and responder
reservation (#308) are now exercised by a **separate disposable executable**:

`v3/pq-go127/cmd/zephyr-v3-peer-lab`

The integration test starts two **different Linux OS processes**, not
two goroutines or mocked signer instances. Each process creates its own
real FIPS204 ML-DSA-65 private key; neither process exports its secret.
A local CI coordinator collects public identities and installs a
test-only full roster and recomputed root once per process.

Using real `127.0.0.1` TCP/HTTP bytes and exact canonical binary wire,
the central test coordinator deliberately **relays exact signed bytes**
between the two child servers. First, a local test coordinator relays exact signed bytes between
the child servers for the replay and malformed-response cases.
**Additionally**, the `/dial` integration sends one trusted lab bootstrap
address to PID A; PID **A itself opens an outbound real localhost TCP
connection to B**, obtains B's ML-DSA answer, verifies it against A's
own freshly issued challenge and pinned expected B key, and consumes
that challenge internally. This runs independently in reverse (B dials A).
Direct dialing refuses non-loopback/DNS addresses, mismatched responder
keys and wrong endpoints. Neither mode provides TLS channel binding,
confidentiality or independently authenticated peer discovery:

- PID A issues a signed ZPH3 random-nonce challenge to **exactly B**.
- PID B verifies independent installed network, epoch, roster root,
  authorized A identity and expected B identity, then atomically
  reserves the entire signed request digest in a bounded 64-entry
  **memory-only** responder journal BEFORE signing the ZPA3 answer.
- PID A verifies the exact **locally outstanding** challenge and both
  real ML-DSA signatures, consuming its issued nonce once.
- The requesting PID additionally stores the **exact currently active signed request bytes** rather than accepting a response to any older, unexpired challenge in its bounded nonce cache. A valid stale signed response injected during a newer challenge is refused and burns the disputed current session. A repeated signed ZPH3 request to B is refused; a replayed signed
  ZPA3 response to A is refused. Rejected forged signed requests cannot
  burn a legitimate B-side reservation. A corrupted ZPA3 answer burns
  the A-side outstanding request, so subsequent legitimate replies to
  the disputed challenge also fail closed.
- The same experiment runs in reverse (B challenges A), proving both
  processes can really authenticate each other's application-level
  possession-of-key evidence.
- Tests also reject premature configuration bypass, reconfiguration,
  unconfigured signing, P-256-sized identities and a public TCP bind.
  The workflow builds the standalone binary and runs the multi-process
  integration with Go 1.27.4 and the race detector.

## CodeQL review: no externally supplied outbound destination

The initial source-only `/dial` handler accepted an HTTP caller-supplied
numeric loopback address. GitHub CodeQL identified this as potentially
**uncontrolled outbound network request**. That is a genuine SSRF
concern even with public IP/DNS disabled: arbitrary localhost ports
may host unrelated privileged services. The handler was therefore
changed to accept ONLY a pinned expected ML-DSA responder public key,
**never a URL, IP or port**.

A private test-coordinator pipe delivers a separate random 256-bit
bootstrap token to the parent for EACH child PID. That token is never
available through the `/identity` HTTP endpoint, is checked in
constant time on the one-time `/configure` call and is erased after
configuration. The authorized bootstrap installs an exact
roster-key-to-canonical-loopback-TCP-endpoint mapping, including each
child's self-address. Non-loopback/DNS, duplicate, noncanonical,
missing or unexpected endpoints are rejected *before* accepting pins.
The `/dial` request may only name an enrolled key; it fetches the
destination from that locked mapping. A no-proxy custom TCP dialer
also rejects any destination different from the one configured,
and HTTP redirects are not followed. Regression tests exercise
wrong per-child bootstrap credentials, arbitrary public URLs,
invalid preconfiguration endpoints and unrecognized peer keys.

**Limitations:** The test parent's bootstrap token does NOT constitute
a distributed operator certificate or independently authenticated
genesis. An attacker with access to the child process's private
stdout/staged token could compromise the one-time lab setup.
Loopback HTTP remains plaintext and there is no PQ-authenticated
TLS binding. The remedied CodeQL finding must be reviewed and
resolved explicitly rather than bypassing repository protections;
mainnet remains NO-GO.

## Exact safety and deployment limitations

**This is NOT a live safe PQ P2P transport.** The HTTP link is
**unencrypted and has no TLS channel binding**; it must never be exposed
to any WAN, SSH tunnel or public reverse proxy. The coordinator uses an
unauthenticated local discovery/bootstrap path and creates its own
research-only roster. It does NOT prove independent genesis trust,
remote operator ownership, Byzantine consensus, secure peer discovery,
relay resistance, real QC-finalized network membership or production
HTTPS identity.

Both child PIDs share the SAME GitHub VM/owner; their ephemeral
in-memory challenge and responder-digest journals disappear on process
restart and can be rolled back through snapshots. There is NO globally
nonrollbackable remote floor, HSM key custody, exclusive operator
lease or permanent replay record. The original source-only
unreserved answer-signing API still exists, so production must enforce
a single verified fail-closed signer boundary; neither an interface nor
this local example satisfies that requirement.

The public workers.dev HTTPS leaf/issuing CA chain still has P-256
signatures (#292); signing the HTTP body or this inner ZPA3 response
does NOT replace TLS server authentication. Deployed cross-host tests,
authenticated genesis and a full correct BFT protocol with persistent
signed intent still block release (#211/#290/#298/#284/#302/#42).
No minting, production funds, Cloudflare/Fly/DNS/CORTEX changes.

**MAINNET NO-GO.**
