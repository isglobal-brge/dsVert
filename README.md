# dsVert

dsVert supports DataSHIELD analysis of vertically partitioned data using
private set intersection, pinned peer identities and secure multiparty
computation. Data custodians retain their own columns and admit aggregate
releases under their DataSHIELD settings.

This development branch is undergoing a substantial migration. A real
two-server Gaussian smoke fit agrees with joined R to 1e-8 for coefficients
and 1e-9 for standard errors. Other families and the complete disclosure
boundary are still being validated; this snapshot is not a validated release.

## Release rules

Each custodian reads `nfilter.tab`, `nfilter.glm` and `nfilter.subset`, then
`default.nfilter.*`, with defaults 3, 0.33 and 3. Models with too many
parameters or rare binary/factor categories are refused. Positive counts and
group aggregates below the configured threshold are refused as a whole.

The analyst may receive sufficient statistics, per-iteration scores,
information matrices and deviance at chosen parameters, and final estimates,
standard errors and variance components. Row-level predictors, linear
predictors, means, weights, residuals, fitted values and random-effect
predictions must remain private to their owner or secret-shared.

## Runtime and identity

Install Go >= 1.25, then install matching client/server versions on all sites.
Source installation builds the runtime for the current host; it requires
access to the declared Go modules or a prepopulated module cache. Custodians
provision an owner-only Ed25519 signing identity and trusted peer public keys.
The package reads those identities; it never creates a persistent identity or
secret during installation, loading or first use. Transient transport keys
and protocol randomness are generated in memory for the active session.

The Go runtime uses a persistent authenticated local worker, bounded binary
frames, authenticated peer envelopes and the existing checked OT arithmetic.
The arithmetic and cryptographic tests are under `inst/dsvert-mpc` in the server
repository. End-to-end DSLite benchmark runners are under `bench/federation`
in the client repository; runs must be externally bounded to 25 minutes.

## Development

Use `devtools::document()` to regenerate R documentation. Run R tests in bounded
chunks and run `R CMD check --as-cran` on both packages. Runtime changes require
`go test ./...`, `go vet ./...` and rebuilding the runtime during source installation.
