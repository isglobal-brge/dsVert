.psi_padded_test_seed <- function(byte) {
  gsub("[\r\n]", "", jsonlite::base64_enc(as.raw(rep(byte, 32L))))
}

.psi_padded_test_with_identity <- function(seed, trusted, code,
                                           peer_name = NULL,
                                           source_data = NULL,
                                           source_data_name = "D",
                                           source_id_col = "id",
                                           source_id = "test-logical-cohort",
                                           source_version = "v1",
                                           source_purpose =
                                             "patient-record-alignment-v1") {
  settings <- list(
    dsvert.identity_seed = seed,
    dsvert.trusted_peers = trusted,
    dsvert.peer_name = peer_name)
  if (!is.null(source_data)) {
    settings <- c(settings, .psi_padded_test_source_options(
      source_data, source_data_name, source_id_col, source_id,
      source_version, source_purpose))
  }
  old <- options(settings)
  on.exit(options(old), add = TRUE)
  force(code)
}

.psi_padded_test_exact_binary <- local({
  cached <- NULL
  function() {
    if (exists(".exact_gc_test_binary", inherits = TRUE)) {
      return(get(".exact_gc_test_binary", inherits = TRUE)())
    }
    if (!is.null(cached) && file.exists(cached)) return(cached)
    source_candidates <- file.path(
      .dsvert_test_source_roots(), "inst", "dsvert-mpc")
    source_candidates <- source_candidates[
      file.exists(file.path(source_candidates, "main.go"))]
    if (!length(source_candidates)) {
      cached <<- .findMpcBinary()
      return(cached)
    }
    go <- Sys.which("go")
    skip_if(!nzchar(go), "Go toolchain is required for padded PSI exact AND")
    source <- source_candidates[[1L]]
    binary <- tempfile("dsvert-mpc-psi-padded-test-")
    status <- withr::with_dir(source, system2(
      go, c("build", "-o", binary, "."), stdout = TRUE, stderr = TRUE))
    skip_if(!identical(attr(status, "status"), NULL) &&
              !identical(attr(status, "status"), 0L),
            paste(status, collapse = "\n"))
    Sys.chmod(binary, mode = "0700")
    cached <<- binary
    binary
  }
})

.psi_padded_test_exact_pump <- function(
    ss_left, ss_right, session_id, operation_id, seeds) {
  if (exists(".exact_gc_test_pump", inherits = TRUE)) {
    return(get(".exact_gc_test_pump", inherits = TRUE)(
      ss_left, ss_right, session_id, operation_id,
      seeds[[1L]], seeds[[2L]]))
  }
  sessions <- list(ss_left, ss_right)
  operation_states <- lapply(
    sessions, .exact_gc_operation_state, operation_id = operation_id)
  ids <- vapply(operation_states, `[[`, character(1L), "self_peer_id")
  names(sessions) <- names(operation_states) <- ids
  seed_by_id <- stats::setNames(as.list(seeds), ids)
  offsets <- stats::setNames(c(0, 0), ids)
  pending <- stats::setNames(vector("list", 2L), ids)
  for (iteration in seq_len(10000L)) {
    responses <- list()
    for (target in ids) {
      source <- setdiff(ids, target)
      delivery <- pending[[source]]
      fields <- if (is.null(delivery)) list(
        delivery_offset = 0,
        delivery_chunk_bytes = 0,
        delivery_payload_hash = "",
        delivery_payload = "",
        delivery_signature = "") else list(
          delivery_offset = delivery$offset,
          delivery_chunk_bytes = delivery$chunk_bytes,
          delivery_payload_hash = delivery$payload_hash,
          delivery_payload = delivery$payload,
          delivery_signature = delivery$signature)
      responses[[target]] <- .psi_padded_test_with_identity(
        seed_by_id[[target]], NULL,
        do.call(.exact_gc_exchange_impl, c(list(
          ss = sessions[[target]], session_id = session_id,
          operation_id = operation_id, peer_id = target,
          read_offset = offsets[[target]]), fields,
          list(long_poll = FALSE))))
    }
    for (target in ids) {
      source <- setdiff(ids, target)
      delivery <- pending[[source]]
      if (!is.null(delivery)) {
        expected <- delivery$offset + delivery$chunk_bytes
        if (responses[[target]]$inbound_size != expected) {
          stop("Padded PSI exact AND returned a conflicting acknowledgment.")
        }
        offsets[[source]] <- expected
        pending[[source]] <- NULL
      }
    }
    for (source in ids) {
      envelope <- responses[[source]]$outbound
      if (is.null(envelope) || envelope$offset < offsets[[source]]) next
      if (envelope$offset != offsets[[source]]) {
        stop("Padded PSI exact AND returned a byte gap.")
      }
      if (is.null(pending[[source]])) {
        pending[[source]] <- envelope
      } else if (!identical(pending[[source]], envelope)) {
        stop("Padded PSI exact AND changed an unacknowledged envelope.")
      }
    }
    complete <- vapply(responses, function(value) {
      identical(value$state, "complete") && isTRUE(value$stored)
    }, logical(1L))
    if (all(complete) && all(vapply(pending, is.null, logical(1L)))) {
      return(invisible(iteration))
    }
    Sys.sleep(0.002)
  }
  stop("Padded PSI exact AND integration pump did not converge.")
}

.psi_padded_test_run_k2 <- function(
    ids_a, ids_b, suffix, source_version = "v1",
    seed_bytes = c(alpha = 31L, beta = 47L)) {
  stopifnot(is.numeric(seed_bytes), length(seed_bytes) == 2L,
            !is.null(names(seed_bytes)),
            identical(sort(names(seed_bytes)), c("alpha", "beta")))
  seeds <- vapply(seed_bytes, .psi_padded_test_seed, character(1L))
  identities <- lapply(seeds, function(seed) .callMpcTool(
    "derive-identity", list(seed = seed)))
  data <- list(
    alpha = data.frame(id = ids_a, a = seq_along(ids_a),
                       stringsAsFactors = FALSE),
    beta = data.frame(id = rev(ids_b), b = seq_along(ids_b),
                      stringsAsFactors = FALSE))
  states <- list(alpha = new.env(parent = emptyenv()),
                 beta = new.env(parent = emptyenv()))
  session_id <- paste0("12345678-1234-4234-9234-123456789ab", suffix)
  operation_id <- paste0("op_", strrep(suffix, 32L))
  offers <- lapply(names(states), function(peer) {
      .psi_padded_test_with_identity(
      seeds[[peer]], c(),
      .psi_padded_init_impl(
        states[[peer]], data[[peer]], "D", "id", session_id, operation_id),
      source_data = data[[peer]], source_version = source_version)
  })
  names(offers) <- names(states)
  bound <- lapply(names(states), function(peer) {
    other <- setdiff(names(states), peer)
    trusted <- stats::setNames(
      identities[[other]]$identity_pk, other)
    .psi_padded_test_with_identity(
      seeds[[peer]], trusted,
      .psi_padded_bind_impl(states[[peer]], offers, names(states)),
      peer_name = peer)
  })
  names(bound) <- names(states)
  receipts <- lapply(bound, `[[`, "receipt")
  for (peer in names(states)) {
    .psi_padded_confirm_impl(states[[peer]], receipts)
    .psi_padded_prepare_impl(states[[peer]], data[[peer]])
  }
  contract <- states$alpha$.psi_padded_state$contract
  reference <- contract$reference_peer
  target <- setdiff(names(states), reference)

  reference_export <- .psi_padded_test_with_identity(
    seeds[[reference]], NULL,
    .psi_padded_reference_export_impl(states[[reference]], target))
  target_export <- .psi_padded_test_with_identity(
    seeds[[target]], NULL,
    .psi_padded_target_process_impl(
      states[[target]], reference_export$envelope))
  double_export <- .psi_padded_test_with_identity(
    seeds[[reference]], NULL,
    .psi_padded_reference_double_impl(
      states[[reference]], target, target_export$envelope))
  membership <- .psi_padded_test_with_identity(
    seeds[[target]], NULL,
    .psi_padded_target_match_impl(
      states[[target]], double_export$envelope))
  for (compute in contract$compute_peers) {
    transport <- .psi_padded_publish_envelope(
      states[[target]], membership$envelopes[[compute]],
      .psi_padded_membership_context(
        states[[target]]$.psi_padded_state, target, compute),
      force_relay = FALSE)
    incoming <- .psi_padded_resolve_envelope(
      states[[compute]],
      if (identical(transport$transport, "inline")) {
        transport$envelope
      } else "",
      if (identical(transport$transport, "local")) {
        # DSI carries this descriptor through JSON. Whole-valued doubles are
        # decoded as integers, which is semantically equivalent and must not
        # invalidate an otherwise exact authenticated transport binding.
        jsonlite::fromJSON(
          .psi_padded_canonical_json(transport$relay),
          simplifyVector = FALSE)
      } else NULL,
      .psi_padded_membership_context(
        states[[compute]]$.psi_padded_state, target, compute))
    .psi_padded_membership_accept_impl(
      states[[compute]], target, incoming)
  }
  sums <- lapply(contract$compute_peers, function(peer) {
    states[[peer]]$.psi_padded_state$membership_sum_share
  })
  global <- .psi_padded_and_reference(sums[[1L]], sums[[2L]], 1L)
  ref_state <- states[[reference]]$.psi_padded_state
  ref_state$global_membership_chunks <- list(`1` = global)
  states[[reference]]$.psi_padded_state <- ref_state

  final <- .psi_padded_test_with_identity(
    seeds[[reference]], NULL,
    .psi_padded_final_prepare_impl(states[[reference]]))
  aligned <- list()
  aligned[[reference]] <- tryCatch(.psi_padded_test_with_identity(
    seeds[[reference]], NULL,
    .psi_padded_filter_impl(states[[reference]], data[[reference]])), error = identity)
  aligned[[target]] <- tryCatch(.psi_padded_test_with_identity(
    seeds[[target]], NULL,
    .psi_padded_filter_impl(
      states[[target]], data[[target]], final$envelopes[[target]])), error = identity)
  attestations <- lapply(names(states), function(peer) {
    if (inherits(aligned[[peer]], "error")) return(NULL)
    .psi_padded_attestation_impl(states[[peer]], aligned[[peer]])
  })
  names(attestations) <- names(states)
  list(
    contract = contract, states = states, data = data, seeds = seeds,
    identities = identities, aligned = aligned, attestations = attestations,
    visible_lengths = c(
      reference = nchar(reference_export$envelope, type = "bytes"),
      target = nchar(target_export$envelope, type = "bytes"),
      doubled = nchar(double_export$envelope, type = "bytes"),
      membership_1 = nchar(membership$envelopes[[1L]], type = "bytes"),
      membership_2 = nchar(membership$envelopes[[2L]], type = "bytes"),
      final = nchar(final$envelopes[[target]], type = "bytes")))
}

.psi_padded_test_run_multi <- function(
    ids_by_peer, suffix, source_version = "v1") {
  stopifnot(is.list(ids_by_peer), length(ids_by_peer) >= 2L,
            length(ids_by_peer) <= 5L, !is.null(names(ids_by_peer)))
  peers <- names(ids_by_peer)
  seed_bytes <- c(23L, 59L, 97L, 131L, 173L)[seq_along(peers)]
  seeds <- stats::setNames(lapply(seed_bytes, .psi_padded_test_seed), peers)
  identities <- lapply(seeds, function(seed) .callMpcTool(
    "derive-identity", list(seed = seed)))
  data <- stats::setNames(lapply(peers, function(peer) {
    value <- data.frame(
      id = ids_by_peer[[peer]], value = seq_along(ids_by_peer[[peer]]),
      stringsAsFactors = FALSE)
    names(value)[[2L]] <- paste0("value_", peer)
    value
  }), peers)
  states <- stats::setNames(lapply(peers, function(peer) {
    new.env(parent = emptyenv())
  }), peers)
  session_id <- paste0("22345678-1234-4234-9234-123456789ab", suffix)
  operation_id <- paste0("op_", strrep(suffix, 32L))
  offers <- stats::setNames(lapply(peers, function(peer) {
    .psi_padded_test_with_identity(
      seeds[[peer]], c(), .psi_padded_init_impl(
        states[[peer]], data[[peer]], "D", "id", session_id, operation_id),
      source_data = data[[peer]], source_version = source_version)
  }), peers)
  bound <- stats::setNames(lapply(peers, function(peer) {
    others <- setdiff(peers, peer)
    trusted <- stats::setNames(vapply(
      identities[others], `[[`, character(1L), "identity_pk"), others)
    .psi_padded_test_with_identity(
      seeds[[peer]], trusted,
      .psi_padded_bind_impl(states[[peer]], offers, peers),
      peer_name = peer)
  }), peers)
  receipts <- lapply(bound, `[[`, "receipt")
  for (peer in peers) {
    .psi_padded_confirm_impl(states[[peer]], receipts)
    .psi_padded_prepare_impl(states[[peer]], data[[peer]])
  }
  contract <- states[[1L]]$.psi_padded_state$contract
  reference <- contract$reference_peer
  memberships <- list()
  pair_lengths <- list()
  for (target in .psi_padded_targets(contract)) {
    reference_export <- .psi_padded_test_with_identity(
      seeds[[reference]], NULL,
      .psi_padded_reference_export_impl(states[[reference]], target))
    target_export <- .psi_padded_test_with_identity(
      seeds[[target]], NULL,
      .psi_padded_target_process_impl(
        states[[target]], reference_export$envelope))
    double_export <- .psi_padded_test_with_identity(
      seeds[[reference]], NULL,
      .psi_padded_reference_double_impl(
        states[[reference]], target, target_export$envelope))
    membership <- .psi_padded_test_with_identity(
      seeds[[target]], NULL,
      .psi_padded_target_match_impl(
        states[[target]], double_export$envelope))
    memberships[[target]] <- membership$envelopes
    pair_lengths[[target]] <- c(
      reference = nchar(reference_export$envelope, type = "bytes"),
      target = nchar(target_export$envelope, type = "bytes"),
      doubled = nchar(double_export$envelope, type = "bytes"),
      membership = vapply(
        membership$envelopes, nchar, integer(1L), type = "bytes"))
    for (compute in contract$compute_peers) {
      .psi_padded_membership_accept_impl(
        states[[compute]], target, membership$envelopes[[compute]])
    }
  }
  sums <- lapply(contract$compute_peers, function(peer) {
    states[[peer]]$.psi_padded_state$membership_sum_share
  })
  global <- .psi_padded_and_reference(
    sums[[1L]], sums[[2L]], length(contract$peer_names) - 1L)
  ref_state <- states[[reference]]$.psi_padded_state
  ref_state$global_membership_chunks <- list(`1` = global)
  states[[reference]]$.psi_padded_state <- ref_state
  final <- .psi_padded_test_with_identity(
    seeds[[reference]], NULL,
    .psi_padded_final_prepare_impl(states[[reference]]))
  aligned <- list()
  for (peer in peers) {
    aligned[[peer]] <- .psi_padded_test_with_identity(
      seeds[[peer]], NULL,
      .psi_padded_filter_impl(
        states[[peer]], data[[peer]],
        if (identical(peer, reference)) NULL else final$envelopes[[peer]]))
  }
  list(
    contract = contract, states = states, data = data, seeds = seeds,
    identities = identities, memberships = memberships,
    pair_lengths = pair_lengths, final = final, aligned = aligned)
}

test_that("padded PSI bind requires a server-authoritative local name", {
  peers <- c("alpha", "beta")
  seeds <- c(
    alpha = .psi_padded_test_seed(181L),
    beta = .psi_padded_test_seed(197L))
  identities <- lapply(seeds, function(seed) .callMpcTool(
    "derive-identity", list(seed = seed)))
  states <- stats::setNames(lapply(peers, function(peer) {
    new.env(parent = emptyenv())
  }), peers)
  data <- stats::setNames(lapply(peers, function(peer) {
    data.frame(id = c("shared", peer), stringsAsFactors = FALSE)
  }), peers)
  session_id <- "32345678-1234-4234-9234-123456789abc"
  operation_id <- paste0("op_", strrep("9", 32L))
  offers <- stats::setNames(lapply(peers, function(peer) {
    .psi_padded_test_with_identity(
      seeds[[peer]], c(), .psi_padded_init_impl(
        states[[peer]], data[[peer]], "D", "id",
        session_id, operation_id), source_data = data[[peer]])
  }), peers)
  trusted <- c(beta = identities$beta$identity_pk)
  expect_error(.psi_padded_test_with_identity(
    seeds[["alpha"]], trusted,
    .psi_padded_bind_impl(states$alpha, offers, peers),
    peer_name = NULL),
    "server-authoritative logical site name")
  expect_null(states$alpha$.psi_padded_state$contract)
})

test_that("padded PSI production bootstraps reject a different authorized purpose", {
  peers <- c("alpha", "beta")
  seeds <- c(
    alpha = .psi_padded_test_seed(211L),
    beta = .psi_padded_test_seed(223L))
  identities <- lapply(seeds, function(seed) .callMpcTool(
    "derive-identity", list(seed = seed)))
  states <- stats::setNames(lapply(peers, function(peer) {
    new.env(parent = emptyenv())
  }), peers)
  data <- stats::setNames(lapply(peers, function(peer) {
    data.frame(id = c("shared", peer), stringsAsFactors = FALSE)
  }), peers)
  session_id <- "72345678-1234-4234-9234-123456789abc"
  operation_id <- paste0("op_", strrep("7", 32L))
  offers <- stats::setNames(lapply(peers, function(peer) {
    .psi_padded_test_with_identity(
      seeds[[peer]], c(), .psi_padded_init_impl(
        states[[peer]], data[[peer]], "D", "id", session_id, operation_id),
      source_data = data[[peer]],
      source_purpose = if (identical(peer, "alpha")) {
        "patient-record-alignment-v1"
      } else {
        "different-analysis-purpose-v1"
      })
  }), peers)
  trusted <- c(beta = identities$beta$identity_pk)

  expect_error(
    .psi_padded_test_with_identity(
      seeds[["alpha"]], trusted,
      .psi_padded_bind_impl(states$alpha, offers, peers),
      peer_name = "alpha"),
    "server-owned policy")
  expect_null(states$alpha$.psi_padded_state$contract)
})



.psi_padded_test_attestation_ds <- function(
    result, peer, session_id = result$contract$session_id,
    data = result$aligned[[peer]]) {
  evaluation <- list2env(
    list(DA = data, session_id = session_id),
    parent = asNamespace("dsVert"))
  testthat::with_mocked_bindings(
    evalq(psiPaddedAttestationDS("DA", session_id), evaluation),
    .S = function(value) {
      if (!identical(value, result$contract$session_id)) {
        stop("Unexpected padded PSI test session", call. = FALSE)
      }
      result$states[[peer]]
    },
    .package = "dsVert")
}



test_that("zero, one and full matches have the same public transcript shape", {
  old <- options(
    dsvert.psi.pseudonym_mode = "none",
    dsvert.psi.require_keyed_pseudonyms = FALSE,
    dsvert.psi.max_input_ids = 64L,
    dsvert.psi.padded_missing_policy = "id_only")
  on.exit(options(old), add = TRUE)
  scenarios <- list(
    zero = list(sprintf("a-%02d", 1:64), sprintf("b-%02d", 1:64), "b"),
    one = list(sprintf("a-%02d", 1:64),
               c("a-01", sprintf("b-%02d", 2:64)), "c"),
    full = list(sprintf("a-%02d", 1:64), sprintf("a-%02d", 1:64), "d"))
  results <- lapply(scenarios, function(args) {
    do.call(.psi_padded_test_run_k2, args)
  })
  shapes <- lapply(results, `[[`, "visible_lengths")
  expect_identical(shapes$zero, shapes$one)
  expect_identical(shapes$one, shapes$full)
  for (scenario in c("zero", "one")) {
    value <- results[[scenario]]
    for (peer in names(value$aligned)) {
      expect_s3_class(value$aligned[[peer]], "error")
      expect_match(conditionMessage(value$aligned[[peer]]), "nfilter.subset")
    }
  }
  expect_identical(nrow(results$full$aligned[[results$full$contract$reference_peer]]), 64L)
})


test_that("K>=3 membership relay attacks fail without changing the result", {
  old <- options(
    dsvert.psi.pseudonym_mode = "none",
    dsvert.psi.require_keyed_pseudonyms = FALSE,
    dsvert.psi.max_input_ids = 64L,
    dsvert.psi.padded_missing_policy = "id_only")
  on.exit(options(old), add = TRUE)
  ids <- list(
    alpha = sprintf("id-%02d", 1:20),
    beta = sprintf("id-%02d", 5:24),
    gamma = sprintf("id-%02d", 8:27))
  result <- .psi_padded_test_run_multi(ids, "7")
  contract <- result$contract
  compute <- contract$compute_peers[[1L]]
  targets <- .psi_padded_targets(contract)
  state <- result$states[[compute]]$.psi_padded_state
  expect_true(all(vapply(state$membership_received, function(receipt) {
    identical(names(receipt), c("payload_sha256", "envelope_sha256")) &&
      all(grepl("^[0-9a-f]{64}$", unlist(receipt, use.names = FALSE)))
  }, logical(1L))))
  expect_false(any(vapply(state$membership_received, function(receipt) {
    any(c("share", "envelope") %in% names(receipt))
  }, logical(1L))))
  state$membership_received <- list()
  state$membership_sum_share <- NULL
  state$phase <- "prepared"
  result$states[[compute]]$.psi_padded_state <- state

  expect_error(.psi_padded_membership_accept_impl(
    result$states[[compute]], targets[[2L]],
    result$memberships[[targets[[2L]]]][[compute]]),
    "reordered membership")
  first <- result$memberships[[targets[[1L]]]][[compute]]
  expect_silent(.psi_padded_membership_accept_impl(
    result$states[[compute]], targets[[1L]], first))
  expect_silent(.psi_padded_membership_accept_impl(
    result$states[[compute]], targets[[1L]], first))
  expect_error(.psi_padded_membership_accept_impl(
    result$states[[compute]], targets[[2L]], first),
    "context mismatch|authentication failed")
  expect_silent(.psi_padded_membership_accept_impl(
    result$states[[compute]], targets[[2L]],
    result$memberships[[targets[[2L]]]][[compute]]))
  expect_false(is.null(
    result$states[[compute]]$.psi_padded_state$membership_sum_share))
})

test_that("purpose-bound padded PSI AND completes through exact GC/OT", {
  skip_on_cran()
  binary <- .psi_padded_test_exact_binary()
  old <- options(
    dsvert.mpc_binary = binary,
    dsvert.psi.pseudonym_mode = "none",
    dsvert.psi.require_keyed_pseudonyms = FALSE,
    dsvert.psi.max_input_ids = 64L,
    dsvert.psi.padded_missing_policy = "id_only",
    dsvert.exact_gc.ttl_seconds = 300,
    dsvert.exact_gc.chunk_bytes = 65536,
    dsvert.exact_gc.spool_max_bytes = 8 * 1024^2)
  on.exit(options(old), add = TRUE)
  ids <- list(
    alpha = sprintf("id-%02d", 1:20),
    beta = sprintf("id-%02d", 5:24),
    gamma = sprintf("id-%02d", 8:27))
  result <- .psi_padded_test_run_multi(ids, "8")
  contract <- result$contract
  compute <- contract$compute_peers
  reference <- contract$reference_peer
  for (peer in compute) {
    other <- setdiff(compute, peer)
    ss <- result$states[[peer]]
    ss$.session_id <- paste0(contract$session_id, "_psi_", peer)
    state <- ss$.psi_padded_state
    state$phase <- "prepared"
    ss$.psi_padded_state <- state
    trusted <- stats::setNames(
      result$identities[[other]]$identity_pk, other)
    bound <- .psi_padded_test_with_identity(
      result$seeds[[peer]], trusted,
      .psi_padded_exact_transport_impl(ss))
    expect_true(isTRUE(bound$bound))
    expect_identical(bound$peer, other)
    expect_identical(
      .psi_padded_test_with_identity(
        result$seeds[[peer]], trusted,
        .psi_padded_exact_transport_impl(ss)),
      bound)
  }
  chunk <- .psi_padded_and_chunk_contract(contract, 1L)
  initialized <- list()
  for (peer in compute) {
    other <- setdiff(compute, peer)
    trusted <- stats::setNames(
      result$identities[[other]]$identity_pk, other)
    initialized[[peer]] <- .psi_padded_test_with_identity(
      result$seeds[[peer]], trusted,
      testthat::with_mocked_bindings(
        .psi_padded_and_start_impl(
          result$states[[peer]], 1L, binary = binary),
        .exact_gc_record_private_error = function(state, message) {
          log <- file.path(state$spool, "worker-private.log")
          detail <- if (file.exists(log)) {
            paste(readLines(log, warn = FALSE), collapse = " | ")
          } else "worker log absent"
          stop(message, ": ", detail, call. = FALSE)
        },
        .package = "dsVert"))
  }
  expect_identical(
    initialized[[compute[[1L]]]]$context_hash,
    initialized[[compute[[2L]]]]$context_hash)
  expect_setequal(vapply(initialized, `[[`, character(1L), "role"),
                  c("garbler", "evaluator"))
  expect_true(all(vapply(initialized, `[[`, character(1L), "operation") ==
                    "compare-signed"))
  expect_true(all(vapply(initialized, `[[`, character(1L), "threshold") ==
                    as.character(length(contract$peer_names) - 1L)))
  expect_true(all(vapply(initialized, function(value) {
    is.numeric(value$worker_heartbeat) &&
      length(value$worker_heartbeat) == 1L &&
      !is.na(value$worker_heartbeat) && value$worker_heartbeat >= 1
  }, logical(1L))))
  expect_true(all(vapply(initialized, function(value) {
    is.numeric(value$max_runtime_seconds) &&
      length(value$max_runtime_seconds) == 1L &&
      !is.na(value$max_runtime_seconds) &&
      value$max_runtime_seconds >= value$ttl_seconds
  }, logical(1L))))
  roundtripped <- lapply(initialized, function(value) {
    jsonlite::fromJSON(
      .psi_padded_canonical_json(value), simplifyVector = FALSE)
  })
  expect_true(all(vapply(roundtripped, function(value) {
    all(c("worker_heartbeat", "max_runtime_seconds") %in% names(value)) &&
      !any(c(
        "master_key", "source_share", "private_seed", "spool", "process",
        "transport_sk") %in% names(value))
  }, logical(1L))))
  .psi_padded_test_exact_pump(
    result$states[[compute[[1L]]]], result$states[[compute[[2L]]]],
    contract$session_id, chunk$operation_id, result$seeds[compute])
  outputs <- list()
  for (peer in compute) {
    outputs[[peer]] <- .psi_padded_test_with_identity(
      result$seeds[[peer]], NULL,
      .psi_padded_and_finalize_impl(result$states[[peer]], 1L))
  }
  reference_state <- result$states[[reference]]$.psi_padded_state
  expected <- reference_state$global_membership_chunks[["1"]]
  reference_state$and_received <- list()
  reference_state$global_membership_chunks <- list()
  result$states[[reference]]$.psi_padded_state <- reference_state
  for (peer in compute) {
    .psi_padded_and_accept_impl(
      result$states[[reference]], 1L, peer, outputs[[peer]]$envelope)
  }
  actual <- result$states[[reference]]$.psi_padded_state$
    global_membership_chunks[["1"]]
  expect_identical(actual, expected)
  expect_identical(sum(actual), 13L)
  capability <- .exact_gc_capability_probe()
  expect_false(is.null(capability))
  expect_true(isTRUE(capability$canonical_input_encoding))
  expect_false(any(grepl("dcf", c(
    initialized[[1L]]$purpose, initialized[[2L]]$purpose),
    ignore.case = TRUE)))
  for (ss in result$states[compute]) .exact_gc_abort_all(ss)
})
