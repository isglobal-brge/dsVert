# dsVert 2: identity, alignment and model boundary

This development branch implements keys, local recognition lists, people matching, sealed row-order reuse and candidate protected model producers. Family coverage and refusals are tracked in `inst/docs/scenarios.md`; step 2d remains incomplete. The previous computation transport is not registered and its native commands are unavailable. Existing arithmetic sources remain for migration; they are not a supported computation route.

## Service identities and configuration

`ds.vert.key()` reads each running service's public Ed25519 key. The native worker creates it on first use, in an owner-only `key` file under the private service folder; installation and package loading do not create it. R receives public bytes or signatures, never a private seed or private key. The default folder is `$ROCK_HOME/.dsvert`, otherwise `$HOME/.dsvert`. Infrastructure may supply `DSVERT_STATE_DIR`; this is not an R option. Run discovery through DataSHIELD as the service user. An unconfigured root console is refused.

A lock serializes creation, including concurrent sessions. The key records its file's device and inode; an ordinary copied file is replaced. This is a local copy check, not proof of container identity. Device changes, shared filesystems, replicas, image copying and volume persistence need real deployment validation. Discovery returns a public storage note; it does not pretend to establish whether a Docker volume is named. Keep a persistent service volume and verify keys after upgrades. Key loss or replacement requires registering the new public key and starting new logins. The option-based private-key fallback is not implemented: private material is never accepted in R options. Armadillo profiles that discard their filesystem therefore still need a persistent-volume solution.

Administrators configure only `dsvert.trusted`, containing public keys: one key, character vectors, comma/space/newline lists, and quoted lists work. Displayed keys are 45 ASCII letters; standard and URL-safe base64 public-key encodings are also decoded. Comparisons and deduplication use the 32 public bytes. A server's own key is harmless. The first dsVert call pins the list in the native worker for that login; a changed list takes effect in a new login. `ds.vert.trusted()` displays connections and unknown registered keys.

Each hospital must independently confirm the keys it registers. Software cannot detect an administrator deliberately registering a rogue key.

## Protections retained

- Native-only private keys and owner-only files prevent dsVert returns and saved R workspaces from carrying service signing secrets.
- Every server independently approves every other key; no authority or transmitted list can substitute for local approval.
- Signed hellos bind a fresh X25519 public key, random nonce, session identifier and local source routing to an Ed25519 identity.
- A hash of all hellos and the complete alignment plan enters every HKDF message-key derivation. AES-GCM authenticates sender, recipient, step and sequence number. Key confirmation precedes identifier processing.
- Session keys bind once. A duplicate public identity cannot occupy two slots. Fresh sessions draw fresh key agreement secrets and matching masks.
- Unique eligible identifiers, current-source validation and nfilter.subset prevent ambiguous row alignment and undersized common-cohort materialization.
- Saved row orders use authenticated encryption derived from the service private key, binding owner, all participants, source names, identifier snapshot and alignment identifier. Every server confirms the same alignment and count before reuse/materialization.

The alignment plan opens only the common count. Each implemented model has its own federation-bound variable and total plan, native role checks and disclosure checks before release. Three-or-more-owner private joint admission and row products remain unavailable; complete-cohort models use draft-3 step 17. Candidate cross-sum parameters, the complete transcript and whole-fit numerical bounds still need outside review. The old model transports cannot bypass this boundary.

## What matching reveals and retains

Two owners: the P-256 hash-to-curve implementation masks shuffled identifier sets. Each set traverses both participants; a collector, selected by public-key order solely for routing, intersects the fully masked sets. It has no admission authority. Each hospital learns its own matched people and the common count, and observes the other set's length. Three or more owners: this collecting protocol is refused, because the collector could compare overlaps between other hospitals. They match people with PSImple (Ben-Efraim, Nissenbaum, Omri, Paskin-Cherniavsky, AsiaCCS 2022; multi-owner specification draft 2, steps 13-17): every owner leads one run of the paper's Figure 5, in which only the leader learns the set held by all owners and nothing about smaller overlaps, with KOS-checked random OTs, coin-tossed filter hashes and the paper's Section 4 parameters (statistical 40, computational 128 bits). Owners learn each other's declared eligible counts; the client relays sealed packets and learns their lengths, which follow from the largest declared count. Rows follow a hash of each identifier salted with the federation context, and every owner confirms the same count and alignment identifier. A packet that does not open, a failed consistency check or malformed authenticated content locks the pair as an incident. The composition of the m runs, the relay, the OT extension as the proof's random OT and the readings listed in `inst/docs/scenarios.md` are on the outside reviewer's list. The analyst sees counts, source names, public keys, ciphertext lengths and sealed objects; no identifiers or row positions are returned in plaintext. Identifier hashing and initial masking now use the pinned `github.com/bytemare/ecc` v0.10.0 P-256 implementation (Fiat field arithmetic and nistec points), keeping clear hash points out of `math/big`. The deployed DST and compressed encodings are preserved. RFC 9380 vectors and transcript fixtures check interoperability, not timing. Runtime still depends on identifier length. The integration and complete protocol remain on the outside reviewer's list; no independent timing or composition approval is claimed. Building the worker now requires Go 1.26 or newer.

Missing identifiers are excluded; repeated eligible identifiers are refused. Use consistent identifier types across sites: numeric identifiers preserve their stored double precision, while text and factor labels are matched as UTF-8 strings. Covariate missingness is left for each estimator. There is no padding, membership circuit, table-registration digest policy or disk journal. Removing the source-registration policy removes its explicit snapshot/purpose restriction: any table assigned to the session can be aligned, under the platform's normal access controls and dsVert's disclosure checks. The 512 MiB estimated matching-work budget is checked before masking; exceeding it currently asks for a streaming core. Source matrices and buffered relay copies require additional memory. Thus this step does not yet satisfy arbitrary-size streaming.

The saved object contains encrypted deterministic row metadata only. It never contains a matching scalar, ephemeral private key, message key or consumable random mask. Its encryption nonce is ordinary ciphertext metadata, not reusable computation randomness. All participating saved parts must identify the same alignment; each login reauthenticates current peers and checks current identifiers. Changed covariates are allowed. Changed identifiers, membership or keys trigger rematching. Closing alignment removes native session state; only the service key and its lock remain on disk.

`datashield.workspace_save()` asks repositories to retain an R workspace. A saved alignment object is instead held by the analyst and contains only sealed row orders plus public routing metadata. Restoring it does not restore native processes, randomness, source tables or credentials. Start a fresh login after session loss and call `ds.vert.align(readRDS("alignment.rds"))`.

## Validation and release limits

Native functional tests and strict DSLite with independent service roots cover public discovery, list formats/pinning, authenticated delivery, recognised subsets, merge parity, restoration and supported aggregate statistics. The supplied exploit-reproduction harnesses were not run or ported. Actual Opal/Rock, Armadillo and Docker boundaries, workspace serialization, profile/replica sharing, malicious-peer behavior and image/volume semantics remain unvalidated. Do not treat this step as a production security certification.
# Federation privacy conformance

Each server signs its effective `datashield.privacyControlLevel` in its hello.
Federation admission requires matching known modes: `permissive`, `avocado`,
`banana`, `carrot`, or `non-permissive`. These names are not a total ordering
(banana and avocado restrict different operations); mutual admission therefore
requires equality. Missing or unknown signed levels are refused. The server
option takes precedence over `default.datashield.privacyControlLevel`, with
`banana` as the package fallback. Clients cannot supply a privacy override.
A change during a resident worker's login destroys its state and requires a
fresh login and alignment. The runtime API is 4.10.0; older workers fail the
compatibility check. Admission, policy semantics and the complete protocol
composition remain on the outside reviewer's list.
