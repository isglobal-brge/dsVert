.pinned_pair_fixture <- function(k) {
  names <- paste0('site_', letters[seq_len(k)])
  identities <- lapply(seq_len(k), function(i) .callMpcTool('derive-identity', list(
    seed = jsonlite::base64_enc(as.raw((seq_len(32L) + 29L * i) %% 256L)))))
  transports <- lapply(names, function(i) .callMpcTool('transport-keygen', list()))
  names(identities) <- names(transports) <- names
  info <- lapply(names, function(name) list(identity_pk = identities[[name]]$identity_pk,
    signature = .sign_transport_pk(transports[[name]]$public_key, identities[[name]]$identity_sk)))
  names(info) <- names
  list(identities = identities, transports = transports, info = info,
    keys = lapply(transports, `[[`, 'public_key'))
}
.pinned_pair_session <- function(fixture, own) {
  s <- new.env(parent = emptyenv())
  .key_put('transport_sk', fixture$transports[[own]]$secret_key, s)
  .key_put('transport_pk', fixture$transports[[own]]$public_key, s)
  .key_put('identity_pk', fixture$identities[[own]]$identity_pk, s)
  s$.exact_gc_transport_initialized <- TRUE
  s
}
.pinned_pair_bind <- function(fixture, own, pair, s, info = fixture$info[pair], keys = fixture$keys[pair]) {
  encode <- function(x) .exact_gc_b64url_encode(charToRaw(as.character(jsonlite::toJSON(x, auto_unbox = TRUE))))
  info <- lapply(info, function(entry) lapply(entry, base64_to_base64url))
  keys <- lapply(keys, base64_to_base64url)
  trusted <- vapply(fixture$identities[setdiff(names(fixture$identities), own)], `[[`, '', 'identity_pk')
  testthat::with_mocked_bindings(
    exactGCBindPeersDS(encode(keys), encode(info), 'a1111111-1111-4111-8111-111111111111'),
    .S = function(session_id) s,
    .get_identity_keypair = function() fixture$identities[[own]],
    .get_trusted_peers = function() trusted,
    .dsvert_require_configured_local_peer_name = function() own,
    .package = 'dsVert')
}
test_that('any authenticated pair within a larger pinset can compute', {
  for(k in c(3L, 5L)) {
    f <- .pinned_pair_fixture(k)
    pair <- names(f$identities)[c(1L,k)]
    sessions <- lapply(pair, function(own) {
      s <- .pinned_pair_session(f, own)
      expect_true(.pinned_pair_bind(f, own, pair, s)$bound)
      expect_identical(names(s$peer_transport_pks), setdiff(pair,own))
      s
    })
    expect_identical(sessions[[1L]]$.exact_gc_peer_binding_digest,
      sessions[[2L]]$.exact_gc_peer_binding_digest)
    s <- sessions[[1L]]
    expect_true(.pinned_pair_bind(f, pair[1L], pair, s,
      info = rev(f$info[pair]), keys = rev(f$keys[pair]))$bound)
  }
})
test_that('pair binding rejects wrong cardinality, substituted pins and signatures', {
  f <- .pinned_pair_fixture(3L); pair <- names(f$identities)[1:2]; own <- pair[1L]
  bind <- function(info = f$info[pair], keys = f$keys[pair])
    .pinned_pair_bind(f, own, pair, .pinned_pair_session(f,own), info, keys)
  expect_error(bind(keys = f$keys), 'one pinned peer')
  expect_error(bind(keys = f$keys[own]), 'one pinned peer')
  swapped <- f$info[rev(pair)]; names(swapped) <- pair
  expect_error(bind(info = swapped), 'relabels or substitutes')
  info <- f$info[pair]; info[[2L]] <- f$info[[3L]]
  expect_error(bind(info = info), class = 'dsvert_peer_not_recognized')
  keys <- f$keys[pair]; keys[[2L]] <- f$keys[[3L]]
  expect_error(bind(keys = keys), 'invalid signature')
})
test_that('a pair binding authenticates the complete custodian pinset', {
  f <- .pinned_pair_fixture(3L); pair <- names(f$identities)[1:2]; own <- pair[1L]
  a <- .pinned_pair_session(f, own); expect_true(.pinned_pair_bind(f, own, pair, a)$bound)
  f$identities[[3L]] <- .callMpcTool('derive-identity', list(
    seed = jsonlite::base64_enc(as.raw(seq_len(32L)))))
  b <- .pinned_pair_session(f, own); expect_true(.pinned_pair_bind(f, own, pair, b)$bound)
  expect_false(identical(a$.exact_gc_peer_binding_digest, b$.exact_gc_peer_binding_digest))
  expect_false(identical(a$.typed_blob_peer_binding_digest, b$.typed_blob_peer_binding_digest))
})

test_that('pair arithmetic preserves and authenticates an existing federation', {
  for (k in c(3L, 5L)) {
    f <- .pinned_pair_fixture(k)
    pair <- names(f$identities)[c(1L, k)]
    sessions <- lapply(pair, function(own) {
      s <- .pinned_pair_session(f, own)
      .dsvert_typed_blob_install_peer_manifest(s, f$info, f$keys, expected_own_name = own)
      s$peer_transport_pks <- f$keys[setdiff(names(f$keys), own)]
      before <- s$.typed_blob_peer_binding_digest
      expect_true(.pinned_pair_bind(f, own, pair, s)$bound)
      expect_identical(s$.typed_blob_peer_binding_digest, before)
      expect_null(s$.typed_blob_parent_binding_digest)
      expect_identical(s$peer_transport_pks, f$keys[setdiff(names(f$keys), own)])
      expect_identical(names(.exact_gc_pair_transport(s)), setdiff(pair, own))
      expect_identical(.exact_gc_vecmul_party_context(s),
        list(self_name = own, peer_name = setdiff(pair, own)))
      expect_true(.pinned_pair_bind(f, own, pair, s)$bound)
      s
    })
    expect_identical(sessions[[1L]]$.exact_gc_peer_binding_digest,
      sessions[[2L]]$.exact_gc_peer_binding_digest)
    own <- pair[[1L]]; s <- sessions[[1L]]
    bystander <- setdiff(names(f$keys), pair)[[1L]]
    s$peer_transport_pks[[bystander]] <- f$keys[[own]]
    expect_error(.pinned_pair_bind(f, own, pair, s), 'federation')
  }
})

test_that('federation binding rejects changed pair keys and changed peers', {
  f <- .pinned_pair_fixture(3L); own <- names(f$keys)[[1L]]
  pair <- names(f$keys)[1:2]
  s <- .pinned_pair_session(f, own)
  .dsvert_typed_blob_install_peer_manifest(s, f$info, f$keys, expected_own_name = own)
  s$peer_transport_pks <- f$keys[-1L]
  original <- s$.typed_blob_peer_binding_digest
  changed <- f
  changed$transports[[2L]] <- .callMpcTool('transport-keygen', list())
  changed$keys[[2L]] <- changed$transports[[2L]]$public_key
  changed$info[[2L]]$signature <- .sign_transport_pk(changed$keys[[2L]], changed$identities[[2L]]$identity_sk)
  expect_error(.pinned_pair_bind(changed, own, pair, s), 'disagrees with the federation')
  expect_null(s$.exact_gc_peer_binding_digest)
  expect_identical(s$.typed_blob_peer_binding_digest, original)
  expect_true(.pinned_pair_bind(f, own, pair, s)$bound)
  expect_error(.pinned_pair_bind(f, own, names(f$keys)[c(1L,3L)], s), 'Conflicting retry')
})
