.exact_gc_test_cache <- new.env(parent = emptyenv())

.exact_gc_test_binary <- function() {
  cached <- .exact_gc_test_cache$binary
  if (!is.null(cached) && file.exists(cached)) return(cached)
  source_candidates <- file.path(
    .dsvert_test_source_roots(), "inst", "dsvert-mpc")
  source_candidates <- source_candidates[
    file.exists(file.path(source_candidates, "main.go"))]
  if (!length(source_candidates)) {
    .exact_gc_test_cache$binary <- .findMpcBinary()
    .exact_gc_test_cache$temporary <- FALSE
    return(.exact_gc_test_cache$binary)
  }
  go <- Sys.which("go")
  skip_if(!nzchar(go), "Go toolchain is required for exact-gc integration test")
  source <- source_candidates[[1L]]
  binary <- tempfile("dsvert-mpc-exact-test-")
  status <- withr::with_dir(source, system2(
    go, c("build", "-o", binary, "."), stdout = TRUE, stderr = TRUE))
  skip_if(!identical(attr(status, "status"), NULL) &&
            !identical(attr(status, "status"), 0L),
          paste(status, collapse = "\n"))
  Sys.chmod(binary, mode = "0700")
  .exact_gc_test_cache$binary <- binary
  .exact_gc_test_cache$temporary <- TRUE
  binary
}

.exact_gc_test_binary_cleanup <- function(binary) {
  if (isTRUE(.exact_gc_test_cache$temporary) &&
      identical(.exact_gc_test_cache$binary, binary)) {
    unlink(binary)
    .exact_gc_test_cache$binary <- NULL
    .exact_gc_test_cache$temporary <- NULL
  }
  invisible(NULL)
}

.exact_gc_test_b64_records <- function(values, bytes) {
  records <- lapply(values, function(value) {
    stopifnot(value >= 0, value <= 255)
    c(as.raw(value), raw(bytes - 1L))
  })
  gsub("[\r\n]", "", jsonlite::base64_enc(do.call(c, records)))
}

.exact_gc_test_add_le <- function(left, right, ring_bits) {
  stopifnot(length(left) == length(right))
  output <- raw(length(left))
  record_bytes <- .exact_gc_record_bytes(ring_bits)
  used_bytes <- as.integer(ceiling(ring_bits / 8))
  stopifnot(length(left) %% record_bytes == 0L)
  for (first in seq.int(1L, length(left), by = record_bytes)) {
    carry <- 0L
    last <- first + record_bytes - 1L
    for (i in seq.int(first, last)) {
      total <- as.integer(left[[i]]) + as.integer(right[[i]]) + carry
      output[[i]] <- as.raw(total %% 256L)
      carry <- total %/% 256L
    }
    if (ring_bits %% 8L) {
      last_used <- first + used_bytes - 1L
      output[[last_used]] <- as.raw(bitwAnd(
        as.integer(output[[last_used]]),
        bitwShiftL(1L, ring_bits %% 8L) - 1L))
    }
    if (used_bytes < record_bytes) {
      output[seq.int(first + used_bytes, last)] <- raw(record_bytes - used_bytes)
    }
  }
  output
}

.exact_gc_test_payload_histogram <- function(values) {
  levels <- c("0", "1-4KiB", "4-64KiB", "64-256KiB",
              "256KiB-1MiB", ">=1MiB")
  bucket <- ifelse(
    values == 0, levels[[1L]],
    ifelse(values <= 4096, levels[[2L]],
      ifelse(values <= 65536, levels[[3L]],
        ifelse(values <= 262144, levels[[4L]],
          ifelse(values < 1048576, levels[[5L]], levels[[6L]])))))
  as.list(stats::setNames(
    as.integer(table(factor(bucket, levels = levels))), levels))
}

.exact_gc_test_trace_summary <- function(trace) {
  if (!length(trace)) return(NULL)
  rows <- do.call(rbind, trace)
  directions <- unique(rows$direction)
  per_direction <- lapply(directions, function(direction) {
    selected <- rows[rows$direction == direction, , drop = FALSE]
    list(
      cycles = nrow(selected),
      active_payload_cycles = sum(selected$payload_bytes > 0),
      worker_write_cycles = sum(selected$worker_write_bytes > 0),
      payload_bytes = sum(selected$payload_bytes),
      worker_write_bytes = sum(selected$worker_write_bytes),
      delivered_bytes = sum(selected$delivered_bytes),
      payload_histogram = .exact_gc_test_payload_histogram(
        selected$payload_bytes),
      worker_write_histogram = .exact_gc_test_payload_histogram(
        selected$worker_write_bytes))
  })
  names(per_direction) <- directions

  by_cycle <- split(rows, rows$cycle)
  flow <- vapply(by_cycle, function(cycle) {
    active <- cycle$direction[cycle$worker_write_bytes > 0 |
                                cycle$payload_bytes > 0 |
                                cycle$delivered_bytes > 0]
    if (!length(active)) "idle" else paste(sort(active), collapse = "+")
  }, character(1L))
  runs <- rle(flow)
  list(
    per_direction = per_direction,
    empty_poll_cycles = sum(flow == "idle"),
    network_active_cycles = sum(flow != "idle"),
    public_flow_runs = data.frame(
      flow = runs$values, cycles = runs$lengths,
      stringsAsFactors = FALSE))
}

.exact_gc_test_delivery_fields <- function(envelope = NULL) {
  if (is.null(envelope)) {
    return(list(
      delivery_offset = 0,
      delivery_chunk_bytes = 0,
      delivery_payload_hash = "",
      delivery_payload = "",
      delivery_signature = ""))
  }
  list(
    delivery_offset = envelope$offset,
    delivery_chunk_bytes = envelope$chunk_bytes,
    delivery_payload_hash = envelope$payload_hash,
    delivery_payload = envelope$payload,
    delivery_signature = envelope$signature)
}

.exact_gc_test_pump <- function(ss_a, ss_b, session_id, operation_id,
                                seed_a, seed_b, concurrent = FALSE) {
  old_identity_seed <- getOption("dsvert.identity_seed")
  on.exit(options(dsvert.identity_seed = old_identity_seed), add = TRUE)
  states <- list(
    .exact_gc_operation_state(ss_a, operation_id),
    .exact_gc_operation_state(ss_b, operation_id))
  ids <- vapply(states, function(state) state$self_peer_id, character(1L))
  names(states) <- ids
  offsets <- stats::setNames(c(0, 0), ids)
  pending <- stats::setNames(vector("list", 2L), ids)
  complete <- stats::setNames(c(FALSE, FALSE), ids)
  seeds <- stats::setNames(c(seed_a, seed_b), ids)
  sessions <- stats::setNames(list(ss_a, ss_b), ids)
  started_at <- proc.time()[["elapsed"]]
  payload_bytes <- 0
  encoded_request_bytes <- 0
  trace_enabled <- nzchar(Sys.getenv("DSVERT_RUN_EXACT_GC_BENCHMARK")) ||
    identical(Sys.getenv("DSVERT_TRACE_EXACT_GC_BENCHMARK"), "true")
  cycle_trace <- list()
  trace_index <- 0L
  outbound_sizes <- stats::setNames(vapply(states, function(state) {
    .exact_gc_offset_read(
      file.path(state$spool, "outbound.head"), "exact-gc outbound head")
  }, numeric(1L)), ids)
  preferred_peer <- NULL

  for (iteration in seq_len(10000L)) {
    requests <- list()
    cycle_delivery <- stats::setNames(c(0, 0), ids)
    had_pending <- any(!vapply(pending, is.null, logical(1L)))
    preferred_before <- preferred_peer
    for (target in ids) {
      source <- setdiff(ids, target)
      if (!is.null(pending[[source]])) {
        cycle_delivery[[source]] <- as.numeric(pending[[source]]$chunk_bytes)
      }
      requests[[target]] <- c(
        list(peer_id = target, read_offset = offsets[[target]]),
        .exact_gc_test_delivery_fields(pending[[source]]),
        list(long_poll = !had_pending &&
          (is.null(preferred_before) || identical(target, preferred_before))))
    }
    encoded_request_bytes <- encoded_request_bytes +
      sum(vapply(requests, function(request) {
        sum(nchar(unlist(request[c(
          "delivery_payload_hash", "delivery_payload",
          "delivery_signature")], use.names = FALSE), type = "bytes")) +
          nchar(request$peer_id, type = "bytes") + 32L
      }, integer(1L)))
    responses <- list()
    if (isTRUE(concurrent)) {
      if (.Platform$OS.type == "windows") {
        stop("Concurrent exact-gc benchmark requires fork support.",
             call. = FALSE)
      }
      jobs <- lapply(ids, function(peer) parallel::mcparallel({
        options(dsvert.identity_seed = seeds[[peer]])
        ss <- sessions[[peer]]
        # processx handles cannot be polled reliably after fork. The real
        # parent-owned worker remains authoritative; done/error marker files
        # are still shared and checked by .exact_gc_refresh in this child.
        child_state <- .exact_gc_operation_state(ss, operation_id)
        child_state$process <- list(is_alive = function() TRUE)
        response <- do.call(.exact_gc_exchange_impl, c(list(
          ss = ss, session_id = session_id,
          operation_id = operation_id), requests[[peer]]))
        state <- .exact_gc_operation_state(ss, operation_id)
        list(
          response = response, status = state$status,
          out_cache = state$out_cache,
          output_key = state$output_key,
          source_key = state$source_key,
          output = if (identical(state$status, "complete")) {
            ss$.exact_gc_outputs[[state$output_key]]
          } else NULL)
      }, silent = TRUE))
      collected <- parallel::mccollect(jobs, wait = TRUE)
      if (length(collected) != length(ids) ||
          any(vapply(collected, inherits, logical(1L), "try-error"))) {
        details <- vapply(collected, function(value) {
          if (inherits(value, "try-error")) as.character(value) else ""
        }, character(1L))
        stop("Concurrent exact-gc benchmark fan-out failed: ",
             paste(details[nzchar(details)], collapse = " | "),
             call. = FALSE)
      }
      for (index in seq_along(ids)) {
        peer <- ids[[index]]
        child <- collected[[index]]
        state <- states[[peer]]
        state$status <- child$status
        state$out_cache <- child$out_cache
        if (identical(child$status, "complete")) {
          sessions[[peer]]$.exact_gc_outputs[[child$output_key]] <- child$output
          sessions[[peer]]$.exact_gc_inputs[[child$source_key]] <- NULL
        }
        responses[[peer]] <- child$response
      }
    } else {
      for (peer in ids) {
        old_seed <- getOption("dsvert.identity_seed")
        options(dsvert.identity_seed = seeds[[peer]])
        responses[[peer]] <- tryCatch(do.call(
          .exact_gc_exchange_impl, c(list(
            ss = sessions[[peer]], session_id = session_id,
            operation_id = operation_id), requests[[peer]])),
          error = function(e) {
            log_path <- file.path(states[[peer]]$spool, "worker-private.log")
            details <- if (file.exists(log_path)) {
              paste(readLines(log_path, warn = FALSE), collapse = " | ")
            } else "worker log absent"
            stop(conditionMessage(e), ": ", details, call. = FALSE)
          })
        options(dsvert.identity_seed = old_seed)
      }
    }
    current_outbound_sizes <- stats::setNames(vapply(states, function(state) {
      .exact_gc_offset_read(
        file.path(state$spool, "outbound.head"), "exact-gc outbound head")
    }, numeric(1L)), ids)
    worker_write_bytes <- current_outbound_sizes - outbound_sizes
    outbound_sizes <- current_outbound_sizes
    cycle_payload <- stats::setNames(c(0, 0), ids)
    new_sources <- character()
    for (target in ids) {
      source <- setdiff(ids, target)
      delivery <- pending[[source]]
      if (!is.null(delivery)) {
        expected <- delivery$offset + delivery$chunk_bytes
        expect_equal(responses[[target]]$inbound_size, expected)
        offsets[[source]] <- expected
        pending[[source]] <- NULL
      }
    }
    for (source in ids) {
      envelope <- responses[[source]]$outbound
      if (is.null(envelope) || envelope$offset < offsets[[source]]) next
      expect_equal(envelope$offset, offsets[[source]])
      if (is.null(pending[[source]])) {
        pending[[source]] <- envelope
        new_sources <- c(new_sources, source)
        payload_bytes <- payload_bytes + as.numeric(envelope$chunk_bytes)
        cycle_payload[[source]] <- as.numeric(envelope$chunk_bytes)
      } else expect_identical(pending[[source]], envelope)
    }
    if (length(new_sources) == 1L) {
      preferred_peer <- new_sources[[1L]]
    } else if (length(new_sources) > 1L) {
      preferred_peer <- NULL
    } else if (!had_pending && !is.null(preferred_before)) {
      preferred_peer <- NULL
    }
    for (peer in ids) {
      complete[[peer]] <- identical(responses[[peer]]$state, "complete")
    }
    if (trace_enabled) {
      for (source in ids) {
        state <- states[[source]]
        direction <- if (identical(state$role, "garbler")) {
          "garbler_to_evaluator"
        } else "evaluator_to_garbler"
        trace_index <- trace_index + 1L
        cycle_trace[[trace_index]] <- data.frame(
          cycle = iteration, direction = direction,
          payload_bytes = cycle_payload[[source]],
          worker_write_bytes = worker_write_bytes[[source]],
          delivered_bytes = cycle_delivery[[source]],
          worker_state = responses[[source]]$state,
          stringsAsFactors = FALSE)
      }
    }
    if (all(complete) && all(vapply(pending, is.null, logical(1L)))) {
      spool_sizes <- vapply(states, function(state) {
        sum(vapply(
          file.path(state$spool, c("inbound.segments", "outbound.segments")),
          .exact_gc_segment_retained_bytes, numeric(1L)))
      }, numeric(1L))
      return(invisible(list(
        rounds = iteration, payload_bytes = payload_bytes,
        encoded_request_bytes = encoded_request_bytes,
        spool_bytes = sum(spool_sizes),
        elapsed_seconds = proc.time()[["elapsed"]] - started_at,
        transport_trace = .exact_gc_test_trace_summary(cycle_trace))))
    }
    Sys.sleep(0.002)
  }
  stop("Exact-gc integration pump did not converge", call. = FALSE)
}

.exact_gc_test_server_call <- function(ss, identity_seed, fun, ...) {
  old <- options(
    dsvert.identity_seed = getOption("dsvert.identity_seed"),
    dsvert.peer_name = getOption("dsvert.peer_name"))
  on.exit(options(old), add = TRUE)
  options(dsvert.identity_seed = identity_seed)
  if (is.character(ss$.exact_gc_self_name) &&
      length(ss$.exact_gc_self_name) == 1L &&
      !is.na(ss$.exact_gc_self_name) && nzchar(ss$.exact_gc_self_name)) {
    options(dsvert.peer_name = ss$.exact_gc_self_name)
  }
  testthat::with_mocked_bindings(
    do.call(fun, list(...)), .S = function(session_id) ss,
    .package = "dsVert")
}

.exact_gc_analysis_test_identity_pk <- function(index) {
  .dsvert_relay_b64url_encode(as.raw(rep(as.integer(index), 32L)))
}

.exact_gc_analysis_test_signature <- function(message, identity_pk) {
  .dsvert_relay_b64url_encode(digest::hmac(
    key = charToRaw(identity_pk), object = message,
    algo = "sha512", serialize = FALSE, raw = TRUE))
}

.exact_gc_analysis_test_verifier <- function(
    message, identity_pk, signature, peer_name) {
  identical(signature,
            .exact_gc_analysis_test_signature(message, identity_pk))
}


.exact_gc_analysis_test_contract <- function(k = 3L, pins = NULL) {
  .exact_gc_analysis_test_fixture(k, pins)$contract
}

test_that("Ring128 decimal residues use exact canonical little-endian records", {
  values <- c(
    "0", "1", "9223372036854775807", "9223372036854775808",
    "170141183460469231731687303715884105728",
    "340282366920938463463374607431768211455")
  encoded <- .exact_gc_decimal_residues_b64(values, 128L)
  raw <- jsonlite::base64_dec(encoded)
  expect_length(raw, 16L * length(values))
  records <- lapply(seq_along(values), function(index) {
    first <- (index - 1L) * 16L + 1L
    raw[first:(first + 15L)]
  })
  expect_true(all(as.integer(records[[1L]]) == 0L))
  expect_identical(as.integer(records[[2L]][[1L]]), 1L)
  expect_identical(as.integer(records[[3L]][1:8]),
                   c(rep(255L, 7L), 127L))
  expect_identical(as.integer(records[[4L]][1:8]),
                   c(rep(0L, 7L), 128L))
  expect_identical(as.integer(records[[5L]][[16L]]), 128L)
  expect_true(all(as.integer(records[[5L]][1:15]) == 0L))
  expect_true(all(as.integer(records[[6L]]) == 255L))
  expect_error(.exact_gc_decimal_residues_b64(
    "340282366920938463463374607431768211456", 128L),
    "outside the requested ring")
  expect_error(.exact_gc_decimal_residues_b64("01", 128L),
               "Invalid exact-gc decimal residue")

  oversized <- tryCatch(.exact_gc_decimal_residues_b64(
    rep("0", 4097L), 128L), error = identity)
  expect_s3_class(oversized, "dsvert_resource_oversize")
  expect_identical(oversized$code, "resource_oversize")
  expect_false(oversized$retryable)

  wire <- .exact_gc_b64url_encode(raw(9L))
  oversized <- tryCatch(.exact_gc_b64url_decode(
    wire, "test payload", max_bytes = 8L), error = identity)
  expect_s3_class(oversized, "dsvert_resource_oversize")
  expect_false(oversized$retryable)

  standard <- gsub("[\r\n]", "", jsonlite::base64_enc(raw(10L)))
  oversized <- tryCatch(.exact_gc_standard_b64_raw(
    standard, 8L, "test residue"), error = identity)
  expect_s3_class(oversized, "dsvert_resource_oversize")
  expect_false(oversized$retryable)
})

test_that("Ring4096 residues use canonical dynamic containers", {
  high <- as.character(openssl::bignum(2) ^ 4095L)
  outside <- as.character(openssl::bignum(2) ^ 4096L)
  encoded <- .exact_gc_decimal_residues_b64(c("0", "1", high), 4096L)
  decoded <- jsonlite::base64_dec(encoded)
  expect_length(decoded, 512L * 3L)
  expect_identical(as.integer(decoded[[513L]]), 1L)
  expect_identical(as.integer(decoded[[1536L]]), 128L)
  expect_error(.exact_gc_decimal_residues_b64(outside, 4096L),
               "outside the requested ring")
})

test_that("exact multiplication planner covers its full dynamic domain", {
  skip_on_cran()
  old <- options(dsvert.mpc_binary = .exact_gc_test_binary())
  on.exit(options(old), add = TRUE)

  ring63 <- .exact_gc_mul_plan("1048576", "1048576", 20L)
  expect_identical(ring63$ring_bits, 63L)
  expect_identical(ring63$backend, "direct-wide")
  expect_identical(ring63$truncated_bound, "1048576")
  expect_true(ring63$raw_product_headroom)
  expect_true(ring63$output_headroom)

  ring127 <- .exact_gc_mul_plan(
    "42535295865117307932921825928971026432", "1", 50L)
  expect_identical(ring127$ring_bits, 127L)
  expect_identical(ring127$backend, "ring127-ot")

  ring127_f16 <- .exact_gc_mul_plan(
    "1073741824", "1073741824", 16L, fixed_ring_bits = 127L)
  expect_identical(ring127_f16$ring_bits, 127L)
  expect_identical(ring127_f16$frac_bits, 16L)
  expect_identical(ring127_f16$backend, "ring127-ot")
  expect_identical(ring127_f16$max_chunk, 256L)

  wide <- .exact_gc_mul_plan(
    "170141183460469231731687303715884105728", "1", 50L)
  expect_gt(wide$ring_bits, 127L)
  expect_lte(wide$ring_bits, .DSVERT_EXACT_GC_MAX_RING_BITS)
  expect_identical(wide$backend, "direct-wide")

  above_512 <- paste0(
    "670390396497129854978701249910292306373968291029619668886178072186",
    "088201503677348840093714908345171384501592909324302542687694140597",
    "3284973216824503042048")
  dynamic <- .exact_gc_mul_plan(above_512, above_512, 0L)
  expect_gt(dynamic$ring_bits, 512L)
  expect_identical(dynamic$container_bits, 1024L)
  expect_identical(dynamic$max_chunk, 16L)

  published_max <- strrep("9", .DSVERT_EXACT_GC_MAX_DECIMAL_BOUND_DIGITS)
  maximum <- .exact_gc_mul_plan(published_max, "1", 0L)
  expect_gt(maximum$ring_bits, 2048L)
  expect_lte(maximum$ring_bits, .DSVERT_EXACT_GC_MAX_RING_BITS)
  expect_identical(maximum$container_bits, 4096L)
  expect_identical(maximum$max_chunk, 1L)

  error <- tryCatch(.exact_gc_mul_plan(
    published_max, published_max, 0L), error = identity)
  expect_s3_class(error, "dsvert_numeric_backend_unrepresentable")
  expect_identical(error$code, "numeric_backend_unrepresentable")
  expect_identical(error$max_ring_bits, .DSVERT_EXACT_GC_MAX_RING_BITS)
})

test_that("the dynamic capability rejects an old Ring512 helper", {
  legacy <- list(
    capability_id = .DSVERT_EXACT_GC_CAPABILITY,
    supported_ring_bits = 63L:512L,
    wire_container_bits = c(64L, 128L, 256L, 512L),
    min_ring_bits = 63L, max_ring_bits = 512L, max_frac_bits = 511L)
  observed <- testthat::with_mocked_bindings(
    .exact_gc_capability_probe(),
    .dsvert_mpc_require_capabilities = function(...) list(exact_gc = TRUE),
    .callMpcTool = function(...) legacy,
    .package = "dsVert")
  expect_null(observed)
})


test_that("exact spool retries are byte-exact and conflicting overlap is fatal", {
  path <- tempfile("exact-gc-append-")
  .exact_gc_private_file(path, as.raw(1:4))
  on.exit(unlink(path), add = TRUE)
  expect_equal(.exact_gc_append_at(path, 2, as.raw(3:6), 100), 6)
  expect_equal(.exact_gc_append_at(path, 2, as.raw(3:6), 100), 6)
  expect_error(.exact_gc_append_at(path, 2, as.raw(c(3, 99)), 100),
               "Conflicting")
})

test_that("segmented exact spool reclaims bytes without changing absolute offsets", {
  spool <- tempfile("exact-gc-segmented-")
  dir.create(spool, mode = "0700")
  on.exit(unlink(spool, recursive = TRUE), add = TRUE)
  for (name in c(
      "inbound.bin", "outbound.bin", "exchange.hb", "worker.hb")) {
    .exact_gc_private_file(
      file.path(spool, name),
      if (name %in% c("exchange.hb", "worker.hb")) charToRaw(".") else raw(0))
  }
  for (name in c("inbound.segments", "outbound.segments")) {
    dir.create(file.path(spool, name), mode = "0700")
  }
  .exact_gc_private_file(
    file.path(spool, "inbound.state"), charToRaw(paste(
      .DSVERT_EXACT_GC_INBOUND_STATE_VERSION, "0", "-", "-", "-",
      sep = "|")))
  for (name in c("inbound.ack", "outbound.head", "outbound.ack")) {
    .exact_gc_private_file(file.path(spool, name), charToRaw("0"))
  }
  state <- new.env(parent = emptyenv())
  state$spool <- spool
  state$spool_max_bytes <- 6
  state$chunk_bytes <- 8
  state$status <- "complete"
  state$ttl_seconds <- 10
  state$process <- list(is_alive = function() TRUE)

  first <- as.raw(1:4)
  # Crash window: the immutable rename completed but inbound.state did not.
  .exact_gc_segment_publish(
    file.path(spool, "inbound.segments"), 0, first, 6)
  expect_identical(.exact_gc_inbound_state_read(state)$head, 0)
  expect_identical(.exact_gc_inbound_append(state, 0, first), 4)
  inbound_files <- .exact_gc_segment_list(
    file.path(spool, "inbound.segments"))$path
  expect_length(inbound_files, 1L)

  # Simulate the worker's durable consume-base commit and reclamation. A lost
  # response can still retry the exact last frame; a changed frame cannot.
  .exact_gc_offset_write(file.path(spool, "inbound.ack"), 4)
  expect_identical(unlink(inbound_files), 0L)
  expect_identical(.exact_gc_inbound_append(state, 0, first), 4)
  expect_error(.exact_gc_inbound_append(state, 0, as.raw(c(1:3, 9))),
               "Conflicting")
  expect_identical(.exact_gc_inbound_append(state, 4, as.raw(5:8)), 8)
  pauses <- 0L
  expect_identical(testthat::with_mocked_bindings(
    .exact_gc_inbound_append(state, 8, as.raw(9:12)),
    .exact_gc_backpressure_pause = function() {
      pauses <<- pauses + 1L
      .exact_gc_offset_write(file.path(spool, "inbound.ack"), 8)
      paths <- .exact_gc_segment_list(
        file.path(spool, "inbound.segments"))$path
      if (length(paths)) unlink(paths)
    }, .package = "dsVert"), 12)
  expect_identical(pauses, 1L)
  expect_error(.exact_gc_inbound_append(state, 0, first), "Conflicting")
  expect_error(.exact_gc_inbound_append(state, 13, as.raw(13)), "offset gap")
  expect_lte(.exact_gc_segment_retained_bytes(
    file.path(spool, "inbound.segments")), state$spool_max_bytes)

  out_dir <- file.path(spool, "outbound.segments")
  .exact_gc_segment_publish(out_dir, 0, as.raw(11:14), 16)
  .exact_gc_segment_publish(out_dir, 4, as.raw(15:18), 16)
  .exact_gc_offset_write(file.path(spool, "outbound.head"), 8)
  expect_identical(.exact_gc_segment_read(state, 2, 6), as.raw(13:18))
  offer <- list(
    offset = 0, chunk_bytes = 4,
    payload_hash = digest::digest(
      as.raw(11:14), algo = "sha256", serialize = FALSE))
  .exact_gc_outbound_offer_write(state, offer)
  # Opposite crash window: the durable absolute ACK base committed but segment
  # reclamation did not. Re-entry completes deletion idempotently.
  .exact_gc_offset_write(file.path(spool, "outbound.ack"), 4)
  expect_identical(.exact_gc_outbound_compact(state, 4), 4)
  expect_identical(.exact_gc_offset_read(
    file.path(spool, "outbound.ack")), 4)
  expect_identical(.exact_gc_segment_retained_bytes(out_dir), 4)
  expect_identical(.exact_gc_segment_read(state, 4, 4), as.raw(15:18))
  expect_identical(.exact_gc_outbound_compact(state, 4), 4)
  expect_error(.exact_gc_outbound_compact(state, 3), "compaction offset")
})

test_that("segmented exact spool fails closed on capacity and content damage", {
  spool <- tempfile("exact-gc-segment-failure-")
  dir.create(spool, mode = "0700")
  on.exit(unlink(spool, recursive = TRUE), add = TRUE)
  out_dir <- file.path(spool, "outbound.segments")
  dir.create(out_dir, mode = "0700")
  state <- new.env(parent = emptyenv())
  state$spool <- spool
  state$chunk_bytes <- 8
  .exact_gc_private_file(file.path(spool, "outbound.head"), charToRaw("4"))
  .exact_gc_private_file(file.path(spool, "outbound.ack"), charToRaw("0"))

  # Once rename commits an inbound segment, the worker owns it and can consume
  # it before the publishing call returns. That successful hand-off must not be
  # mistaken for storage loss by a pathname re-open after publication.
  handoff_dir <- file.path(spool, "handoff.segments")
  dir.create(handoff_dir, mode = "0700")
  private_replace <- .exact_gc_private_replace
  expect_identical(testthat::with_mocked_bindings(
    .exact_gc_segment_publish(handoff_dir, 0, as.raw(1:4), 6),
    .exact_gc_private_replace = function(path, bytes) {
      private_replace(path, bytes)
      unlink(path)
      invisible(path)
    }, .package = "dsVert"), 4)
  expect_length(list.files(handoff_dir), 0L)

  .exact_gc_segment_publish(out_dir, 0, as.raw(1:4), 6)
  before <- list.files(out_dir)
  condition <- tryCatch({
    .exact_gc_segment_publish(out_dir, 4, as.raw(5:7), 6)
    NULL
  }, error = identity)
  expect_s3_class(condition, "dsvert_resource_backpressure")
  expect_identical(condition$code, "resource_backpressure")
  expect_true(condition$retryable)
  expect_identical(list.files(out_dir), before)

  oversize <- tryCatch({
    .exact_gc_segment_publish(out_dir, 4, as.raw(5:11), 6)
    NULL
  }, error = identity)
  expect_s3_class(oversize, "dsvert_resource_oversize")
  expect_identical(oversize$code, "resource_oversize")
  expect_false(oversize$retryable)
  expect_false(inherits(oversize, "dsvert_resource_backpressure"))
  expect_match(conditionMessage(oversize), "dsvert_resource_oversize", fixed = TRUE)

  # Persisting an absolute ACK releases the first immutable segment. The
  # previously backpressured suffix can then be retried unchanged.
  expect_identical(.exact_gc_outbound_compact(state, 4), 4)
  expect_silent(.exact_gc_segment_publish(out_dir, 4, as.raw(5:7), 6))
  .exact_gc_offset_write(file.path(spool, "outbound.head"), 7)
  segment <- .exact_gc_segment_list(out_dir)
  .exact_gc_private_file(segment$path[[1L]], as.raw(c(5, 6, 9)))
  expect_error(.exact_gc_segment_read(state, 4, 3), "hash mismatch")
  expect_identical(.exact_gc_offset_read(
    file.path(spool, "outbound.ack")), 4)
})

test_that("exact transport TTL is a progress lease, not an absolute lifetime", {
  spool <- tempfile("exact-gc-progress-lease-")
  dir.create(spool, mode = "0700")
  on.exit(unlink(spool, recursive = TRUE), add = TRUE)
  for (name in c("inbound.bin", "outbound.bin", "exchange.hb")) {
    .exact_gc_private_file(file.path(spool, name), raw(0))
  }
  for (name in c("inbound.segments", "outbound.segments")) {
    dir.create(file.path(spool, name), mode = "0700")
  }
  .exact_gc_private_file(
    file.path(spool, "inbound.state"), charToRaw(paste(
      .DSVERT_EXACT_GC_INBOUND_STATE_VERSION, "0", "-", "-", "-",
      sep = "|")))
  for (name in c("inbound.ack", "outbound.ack")) {
    .exact_gc_private_file(file.path(spool, name), charToRaw("0"))
  }
  .exact_gc_private_file(file.path(spool, "outbound.head"), charToRaw("1"))
  .exact_gc_segment_publish(
    file.path(spool, "outbound.segments"), 0, as.raw(0x42), 1024^2)
  session_id <- "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  operation_id <- "op_12121212121212121212121212121212"
  peer_id <- paste0("dsv1_", strrep("a", 64L))
  state <- new.env(parent = emptyenv())
  state$status <- "running"
  state$session_id <- session_id
  state$operation_id <- operation_id
  state$self_peer_id <- peer_id
  state$request_max_bytes <- 1024^2
  state$spool_max_bytes <- 1024^2
  state$chunk_bytes <- 64L
  state$spool <- spool
  state$process <- list(is_alive = function() TRUE)
  state$out_cache <- list(
    offset = 0,
    envelope = list(
      offset = 0, chunk_bytes = 1, marker = "cached",
      payload_hash = digest::digest(
        as.raw(0x42), algo = "sha256", serialize = FALSE)))
  state$outbound_ack_offset <- 0
  state$ttl_seconds <- 10
  state$last_activity <- 100
  state$started_at <- 100
  state$max_runtime_seconds <- 100
  state$relay_heartbeat_at <- 100
  state$worker_pid <- 123
  state$worker_heartbeat_session <- strrep("f", 64L)
  state$worker_heartbeat_key <- as.raw(seq_len(32L))
  state$worker_heartbeat_seen_at <- 100
  state$worker_heartbeat_counter <- 1
  state$source_key <- "exact_gc_in_12121212121212121212121212121212"
  state$output_key <- "exact_gc_out_12121212121212121212121212121212"
  ss <- new.env(parent = emptyenv())
  ss$.exact_gc_inputs <- list()
  ss$.exact_gc_inputs[[state$source_key]] <- list(
    claimed_by = operation_id, share = "private")
  ss$.exact_gc_outputs <- list()
  ss$.exact_gc_ops <- new.env(parent = emptyenv())
  ss$.exact_gc_ops[[operation_id]] <- state
  heartbeat_material <- paste(
    "dsvert-exact-gc-worker-heartbeat-v1",
    state$worker_heartbeat_session, "123", "1", sep = "|")
  heartbeat <- list(
    version = "dsvert-exact-gc-worker-heartbeat-v1",
    session_id = state$worker_heartbeat_session,
    pid = 123, counter = 1,
    mac = digest::hmac(
      state$worker_heartbeat_key, charToRaw(heartbeat_material),
      algo = "sha256", serialize = FALSE))
  .exact_gc_private_replace(file.path(spool, "worker.hb"), charToRaw(
    as.character(jsonlite::toJSON(heartbeat, auto_unbox = TRUE))))
  .exact_gc_outbound_offer_write(state, state$out_cache$envelope)
  clock <- 105

  testthat::with_mocked_bindings({
    duplicate <- .exact_gc_exchange_impl(
      ss, session_id, operation_id, peer_id, 0, long_poll = FALSE)
    expect_identical(duplicate$outbound$marker, "cached")
    expect_identical(state$last_activity, 100)
    expect_null(ss$.last_activity)

    clock <- 109
    acknowledged <- .exact_gc_exchange_impl(
      ss, session_id, operation_id, peer_id, 1, long_poll = FALSE)
    expect_null(acknowledged$outbound)
    expect_identical(state$outbound_ack_offset, 1)
    expect_identical(state$last_activity, 109)
    expect_identical(ss$.last_activity, 109)

    # Total elapsed time now exceeds the lease, but verified ACK progress at
    # t=109 keeps the operation live. The empty poll itself renews nothing.
    clock <- 118
    expect_silent(.exact_gc_exchange_impl(
      ss, session_id, operation_id, peer_id, 1, long_poll = FALSE))
    expect_identical(state$last_activity, 109)
    expect_identical(ss$.last_activity, 109)

    clock <- 120
    expect_error(.exact_gc_exchange_impl(
      ss, session_id, operation_id, peer_id, 1, long_poll = FALSE),
      "worker/progress lease")
  }, .exact_gc_now = function() clock, .package = "dsVert")
  expect_identical(state$status, "aborted")
  expect_false(dir.exists(spool))
  expect_null(ss$.exact_gc_inputs[[state$source_key]]$claimed_by)
})

test_that("worker heartbeats are bound to nonce, protocol session and PID", {
  spool <- tempfile("exact-gc-worker-heartbeat-")
  dir.create(spool, mode = "0700")
  on.exit(unlink(spool, recursive = TRUE), add = TRUE)
  state <- new.env(parent = emptyenv())
  state$spool <- spool
  state$worker_pid <- 321
  state$worker_heartbeat_session <- strrep("a", 64L)
  state$worker_heartbeat_key <- as.raw(seq_len(32L))
  state$worker_heartbeat_counter <- 1
  state$worker_heartbeat_seen_at <- 100
  ss <- new.env(parent = emptyenv())
  write_heartbeat <- function(counter, pid = 321,
                              session = state$worker_heartbeat_session,
                              key = state$worker_heartbeat_key) {
    version <- "dsvert-exact-gc-worker-heartbeat-v1"
    material <- paste(version, session, pid, counter, sep = "|")
    record <- list(
      version = version, session_id = session, pid = pid, counter = counter,
      mac = digest::hmac(
        key, charToRaw(material), algo = "sha256", serialize = FALSE))
    .exact_gc_private_replace(
      file.path(spool, "worker.hb"), charToRaw(as.character(
        jsonlite::toJSON(record, auto_unbox = TRUE))))
  }

  write_heartbeat(1)
  expect_false(.exact_gc_observe_worker_heartbeat(ss, state, 101))
  write_heartbeat(2)
  expect_true(.exact_gc_observe_worker_heartbeat(ss, state, 102))
  expect_identical(state$worker_heartbeat_counter, 2)
  expect_identical(ss$.last_activity, 102)

  write_heartbeat(3, pid = 322)
  expect_error(.exact_gc_observe_worker_heartbeat(ss, state, 103),
               "PID mismatch")
  write_heartbeat(3, session = strrep("b", 64L))
  expect_error(.exact_gc_observe_worker_heartbeat(ss, state, 103),
               "Unauthenticated")
  write_heartbeat(3, key = as.raw(rep(9L, 32L)))
  expect_error(.exact_gc_observe_worker_heartbeat(ss, state, 103),
               "Unauthenticated")
  write_heartbeat(1)
  expect_error(.exact_gc_observe_worker_heartbeat(ss, state, 103),
               "rolled back")
})

test_that("exact exchange accepts only one peer-bound scalar v3 route", {
  state <- new.env(parent = emptyenv())
  state$self_peer_id <- paste0("dsv1_", strrep("a", 64L))
  state$peer_id <- paste0("dsv1_", strrep("b", 64L))
  state$session_id <- "12345678-1234-4234-9234-123456789abc"
  state$operation_id <- "op_33333333333333333333333333333333"
  state$context_hash <- strrep("c", 64L)
  state$chunk_bytes <- 1024L
  state$request_max_bytes <- 1024^2
  expect_identical(.exact_gc_decode_route(
    state, state$self_peer_id, 7, 0, 0, "", "", "", TRUE),
                   list(read_offset = 7, delivery = NULL, long_poll = TRUE))
  expect_error(.exact_gc_decode_route(
    state, state$peer_id, 7, 0, 0, "", "", "", TRUE),
               "Invalid exact-gc route")
  expect_error(.exact_gc_decode_route(
    state, state$self_peer_id, 7, 0, 0, "", "", "", 1),
               "Invalid exact-gc route")
  expect_error(.exact_gc_decode_route(
    state, state$self_peer_id, 7, 0, 0, strrep("d", 64L), "", "", TRUE),
               "Invalid exact-gc route")
  expect_error(.exact_gc_decode_route(
    state, state$self_peer_id, 7, "0", 0, "", "", "", TRUE),
               "Invalid exact-gc route")
  expect_error(.exact_gc_decode_route(
    state, state$self_peer_id, 7, 0.5, 1, strrep("d", 64L), "AQ", "AA",
    TRUE), "Invalid exact-gc envelope offset")
  expect_error(.exact_gc_decode_route(
    state, state$self_peer_id, 7, 0, 1, "not-a-hash", "AQ", "AA", TRUE),
    "Invalid exact-gc route")

  expected <- list(
    version = .DSVERT_EXACT_GC_ENVELOPE_VERSION,
    capability_id = .DSVERT_EXACT_GC_CAPABILITY,
    session_id = state$session_id,
    operation_id = state$operation_id,
    context_hash = state$context_hash,
    sender_peer_id = state$peer_id,
    recipient_peer_id = state$self_peer_id,
    offset = 11,
    chunk_bytes = 1,
    payload_hash = strrep("d", 64L),
    payload = "AQ",
    signature = "AA")
  route <- .exact_gc_decode_route(
    state, state$self_peer_id, 7, expected$offset, expected$chunk_bytes,
    expected$payload_hash, expected$payload, expected$signature, FALSE)
  expect_identical(route, list(
    read_offset = 7, delivery = expected, long_poll = FALSE))
})

test_that("scalar exact route removes the redundant outer base64 layer", {
  payload <- paste(rep("A", 4 * ceiling(1024^2 / 3)), collapse = "")
  envelope <- list(
    version = "dsvert-exact-gc-envelope-v1",
    capability_id = "exact_gc_v1",
    session_id = "12345678-1234-4234-9234-123456789abc",
    operation_id = "op_33333333333333333333333333333333",
    context_hash = strrep("c", 64L),
    sender_peer_id = paste0("dsv1_", strrep("a", 64L)),
    recipient_peer_id = paste0("dsv1_", strrep("b", 64L)),
    offset = 0, chunk_bytes = 1024^2,
    payload_hash = strrep("d", 64L), payload = payload,
    signature = strrep("A", 86L))
  delivery_json <- as.character(jsonlite::toJSON(
    envelope, auto_unbox = TRUE, null = "null", digits = NA))
  legacy_route <- list(
    version = "dsvert-exact-gc-route-v2", peer_id = paste0(
      "dsv1_", strrep("a", 64L)), read_offset = 0, delivery = envelope)
  legacy_double_encoded <- .exact_gc_b64url_encode(charToRaw(as.character(
    jsonlite::toJSON(legacy_route, auto_unbox = TRUE, null = "null",
                     digits = NA))))
  direct <- .exact_gc_test_delivery_fields(envelope)
  expect_equal(
    jsonlite::fromJSON(delivery_json, simplifyVector = FALSE), envelope)
  expect_identical(direct$delivery_payload, payload)
  direct_bytes <- sum(nchar(unlist(direct[c(
    "delivery_payload_hash", "delivery_payload", "delivery_signature")],
    use.names = FALSE), type = "bytes")) + 32L
  expect_lt(direct_bytes, nchar(delivery_json, type = "bytes"))
  expect_lt(direct_bytes, 0.8 * nchar(
    legacy_double_encoded, type = "bytes"))
})

test_that("the default exact chunk fits the portable DSLite scalar limit", {
  previous <- options(
    dsvert.exact_gc.chunk_bytes = NULL,
    default.dsvert.exact_gc.chunk_bytes = NULL)
  on.exit(options(previous), add = TRUE)
  chunk_bytes <- .exact_gc_chunk_bytes()
  expect_identical(chunk_bytes, 480L * 1024L)
  # One raw chunk is base64url encoded once as its direct scalar argument.
  # DSLite 1.8 accepts 786,432-character strings but not 1,048,576; leave
  # margin for the authenticated envelope and JSON metadata.
  encoded_payload <- 4 * ceiling(chunk_bytes / 3)
  expect_lt(encoded_payload + 16384, 768L * 1024L)
  envelope <- list(
    version = "dsvert-exact-gc-envelope-v1",
    capability_id = "exact_gc_v1",
    session_id = paste0(rep("a", 64L), collapse = ""),
    operation_id = paste0("op_", paste0(rep("b", 32L), collapse = "")),
    context_hash = paste0(rep("c", 64L), collapse = ""),
    sender_peer_id = paste0("dsv1_", paste0(rep("d", 64L), collapse = "")),
    recipient_peer_id = paste0("dsv1_", paste0(rep("e", 64L), collapse = "")),
    offset = 2^53 - 1, chunk_bytes = chunk_bytes,
    payload_hash = paste0(rep("f", 64L), collapse = ""),
    payload = paste0(rep("A", encoded_payload), collapse = ""),
    signature = paste0(rep("A", 86L), collapse = ""))
  fields <- .exact_gc_test_delivery_fields(envelope)
  expression <- as.call(c(list(
    as.name("exactGCExchangeDS"), session_id = envelope$session_id,
    operation_id = envelope$operation_id,
    peer_id = envelope$recipient_peer_id, read_offset = 2^53 - 1),
    fields, list(long_poll = TRUE)))
  rendered <- paste(deparse(expression, width.cutoff = 500L), collapse = "\n")
  expect_false(grepl("\\\\\"", rendered))
  expect_lt(nchar(rendered, type = "bytes"), 768L * 1024L)
})

test_that("fixed exact coalescing preserves fragments, hashes and terminal progress", {
  path <- tempfile("exact-gc-coalesce-")
  .exact_gc_private_file(path, as.raw(1:2))
  on.exit(unlink(path), add = TRUE)
  state <- new.env(parent = emptyenv())
  state$status <- "complete"
  state$chunk_bytes <- 4
  expect_identical(.exact_gc_read_coalesced(state, path, 0), as.raw(1:2))
  .exact_gc_append_at(path, 2, as.raw(3:5), 100)
  first <- .exact_gc_read_coalesced(state, path, 0)
  last <- .exact_gc_read_coalesced(state, path, 4)
  expect_identical(first, as.raw(1:4))
  expect_identical(last, as.raw(5))
  expect_identical(
    digest::digest(c(first, last), algo = "sha256", serialize = FALSE),
    digest::digest(as.raw(1:5), algo = "sha256", serialize = FALSE))

  empty <- tempfile("exact-gc-coalesce-empty-")
  .exact_gc_private_file(empty, raw(0))
  on.exit(unlink(empty), add = TRUE)
  state$status <- "running"
  immediate_started <- proc.time()[["elapsed"]]
  expect_length(.exact_gc_read_coalesced(
    state, empty, 0, long_poll = FALSE), 0L)
  expect_lt(proc.time()[["elapsed"]] - immediate_started, 0.1)
  started <- proc.time()[["elapsed"]]
  expect_length(.exact_gc_read_coalesced(state, empty, 0), 0L)
  expect_gte(proc.time()[["elapsed"]] - started,
             .DSVERT_EXACT_GC_COALESCE_SECONDS * 0.8)
  expect_lt(proc.time()[["elapsed"]] - started, 0.5)
  state$status <- "complete"
  expect_length(.exact_gc_read_coalesced(state, empty, 0), 0L)

  # The wait topology is machine-checkably public: only worker status, public
  # file size/chunk geometry, the route hint and fixed package constants occur.
  coalesce_code <- paste(deparse(body(.exact_gc_read_coalesced)), collapse = " ")
  expect_false(grepl("share|secret|source_key|input", coalesce_code,
                     ignore.case = TRUE))
  expect_match(coalesce_code,
               "deadline <- started \\+ \\.DSVERT_EXACT_GC_COALESCE_SECONDS")
})

test_that("typed worker failure is fail-closed and retry keeps the logical id", {
  spool <- tempfile("exact-gc-typed-failure-")
  dir.create(spool, mode = "0700")
  on.exit(unlink(spool, recursive = TRUE), add = TRUE)
  Sys.chmod(spool, mode = "0700")
  operation_id <- "op_45454545454545454545454545454545"
  source_key <- "exact_gc_in_45454545454545454545454545454545"
  output_key <- "exact_gc_out_45454545454545454545454545454545"
  context_hash <- strrep("a", 64L)
  state <- new.env(parent = emptyenv())
  state$status <- "running"
  state$session_id <- "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  state$operation_id <- operation_id
  state$attempt <- 1L
  state$spool <- spool
  state$operation <- "truncate-floor"
  state$ring_bits <- 127L
  state$context_hash <- context_hash
  state$source_key <- source_key
  state$output_key <- output_key
  state$out_cache <- list(stale = TRUE)
  state$process <- list(is_alive = function() TRUE)
  failure <- list(
    version = .DSVERT_EXACT_GC_FAILURE_VERSION,
    code = "numeric_backend_unavailable", retryable = TRUE,
    retry_contract = .DSVERT_EXACT_GC_RETRY_CONTRACT,
    operation = state$operation, ring_bits = state$ring_bits,
    context_hash = context_hash)
  .exact_gc_private_file(file.path(spool, "failure.json"), charToRaw(
    as.character(jsonlite::toJSON(failure, auto_unbox = TRUE))))
  .exact_gc_private_file(file.path(spool, "error"), charToRaw("1"))
  .exact_gc_private_file(file.path(spool, "result.json"), charToRaw("stale"))
  .exact_gc_private_file(file.path(spool, "done"), charToRaw("1"))
  ss <- new.env(parent = emptyenv())
  ss$.exact_gc_inputs <- list()
  ss$.exact_gc_inputs[[source_key]] <- list(
    share = "private", claimed_by = operation_id)
  ss$.exact_gc_outputs <- list()
  ss$.exact_gc_outputs[[output_key]] <- list(share = "stale")
  ss$.exact_gc_ops <- new.env(parent = emptyenv())
  ss$.exact_gc_ops[[operation_id]] <- state

  expect_identical(.exact_gc_refresh(ss, state), "failed")
  expect_identical(state$failure_code, "numeric_backend_unavailable")
  expect_true(state$retryable)
  expect_null(state$out_cache)
  expect_null(ss$.exact_gc_outputs[[output_key]])
  expect_null(ss$.exact_gc_inputs[[source_key]]$claimed_by)
  expect_false(file.exists(file.path(spool, "result.json")))
  expect_false(file.exists(file.path(spool, "done")))
  public <- .exact_gc_public_liveness(state)
  expect_identical(public$failure_code, "numeric_backend_unavailable")
  expect_true(public$retryable)
  expect_identical(public$retry_contract,
                   .DSVERT_EXACT_GC_RETRY_CONTRACT)
  expect_false(any(c("share", "message", "detail") %in% names(public)))

  binding <- strrep("a", 64L)
  first <- .exact_gc_protocol_session(
    state$session_id, operation_id, 1L,
    peer_binding_digest = binding)
  retry <- .exact_gc_protocol_session(
    state$session_id, operation_id, 2L,
    peer_binding_digest = binding)
  expect_false(identical(first, retry))
  expect_identical(retry, .exact_gc_protocol_session(
    state$session_id, operation_id, 2L,
    peer_binding_digest = binding))
  expect_false(identical(first, .exact_gc_protocol_session(
    state$session_id, operation_id, 1L,
    peer_binding_digest = strrep("b", 64L))))
  expect_error(.exact_gc_protocol_session(
    state$session_id, operation_id, 1L,
    peer_binding_digest = "relay-selected"),
    "authenticated peer binding")
  .exact_gc_reset_retryable_state(ss, state)
  expect_false(dir.exists(spool))
  expect_null(ss$.exact_gc_ops[[operation_id]])
  expect_null(ss$.exact_gc_inputs[[source_key]]$claimed_by)
})





test_that("dynamic residue records reject non-zero unused high bits", {
  noncanonical <- raw(16L)
  noncanonical[[9L]] <- as.raw(2L)
  encoded <- gsub("[\r\n]", "", jsonlite::base64_enc(noncanonical))
  expect_error(.exact_gc_validate_residue_records(
    encoded, 65L, 1L, "test source"), "Non-canonical")
  noncanonical[[9L]] <- as.raw(1L)
  canonical <- gsub("[\r\n]", "", jsonlite::base64_enc(noncanonical))
  expect_identical(.exact_gc_validate_residue_records(
    canonical, 65L, 1L, "test source"), noncanonical)
})

test_that("GLM manifests resolve only fixed producer-owned slots and bounds", {
  ss <- new.env(parent = emptyenv())
  ss$k2_weights_numeric_family <- "gaussian"
  weighted <- .exact_gc_vecmul_manifest_policy(
    "glm.weighted-residual.v1", "glm.weighted-residual", ss)
  expect_identical(weighted$x_key, "k2_weights_share_fp")
  expect_identical(weighted$y_key, "k2_weight_residual_share_fp")
  expect_identical(weighted$output_key,
                   "k2_weighted_residual_share_fp")
  expect_identical(weighted$ring_bits, 127L)
  expect_identical(weighted$frac_bits, 50L)

  sqrt_weighted <- .exact_gc_vecmul_manifest_policy(
    "glm.weighted-residual.v1", "glm.sqrt-weighted-residual", ss)
  expect_identical(sqrt_weighted$x_key, "k2_sqrt_weights_share_fp")
  expect_identical(sqrt_weighted$output_key,
                   "k2_sqrt_weighted_residual_share_fp")

  ss$k2_weights_numeric_family <- "poisson"
  poisson <- .exact_gc_vecmul_manifest_policy(
    "glm.weighted-residual.v1", "glm.weighted-residual", ss)
  expect_identical(poisson$bound_y, "2361183241434822606848")
  expect_error(.exact_gc_vecmul_manifest_policy(
    "glm.weighted-residual.v1", "glm.unapproved", ss), "not allowlisted")
  ss$k2_weights_numeric_family <- "unsupported"
  expect_error(.exact_gc_vecmul_manifest_policy(
    "glm.weighted-residual.v1", "glm.weighted-residual", ss),
    "provenance is unavailable")

  ss$k2_numeric_family <- "binomial"
  ss$k2_ring <- 127L
  invocation_id <- strrep("a", 32L)
  softplus_purpose <- function(stage) sprintf(
    "glm.binomial-softplus.%s.step-%02d", invocation_id, stage)
  scale <- .exact_gc_vecmul_manifest_policy(
    "glm.binomial-softplus.v1",
    softplus_purpose(0L), ss)
  expect_identical(scale$x_key, "k2_eta_share_fp")
  expect_identical(scale$y_key,
                   paste0("__r127_spconst_", invocation_id))
  expect_identical(scale$output_key,
                   paste0("__r127_spy_", invocation_id))
  step_one <- .exact_gc_vecmul_manifest_policy(
    "glm.binomial-softplus.v1",
    softplus_purpose(1L), ss)
  step_two <- .exact_gc_vecmul_manifest_policy(
    "glm.binomial-softplus.v1",
    softplus_purpose(2L), ss)
  final <- .exact_gc_vecmul_manifest_policy(
    "glm.binomial-softplus.v1",
    softplus_purpose(36L), ss)
  expect_identical(step_one$y_key, paste0("__r127_spbB_", invocation_id))
  expect_identical(step_two$y_key, paste0("__r127_spbA_", invocation_id))
  expect_identical(final$x_key, paste0("__r127_spy_", invocation_id))
  expect_identical(final$y_key, paste0("__r127_spbA_", invocation_id))
  expect_identical(final$output_key,
                   paste0("__r127_spmul36_", invocation_id))
  expect_error(.exact_gc_vecmul_manifest_policy(
    "glm.binomial-softplus.v1",
    softplus_purpose(37L), ss), "stage")
  ss$k2_numeric_family <- "poisson"
  expect_error(.exact_gc_vecmul_manifest_policy(
    "glm.binomial-softplus.v1",
    softplus_purpose(1L), ss), "provenance")

  chisq_purpose <- paste0(
    "chisq.cross.cell-product.", strrep("c", 24L), ".0001")
  ss$.exact_gc_chisq_product <- list(
    status = "preparing", purpose = chisq_purpose,
    x_key = "k2_beaver_x", y_key = "k2_beaver_y",
    output_key = "k2_beaver_z")
  chisq <- .exact_gc_vecmul_manifest_policy(
    "chisq.cross.cell-product.v1", chisq_purpose, ss)
  expect_identical(chisq, list(
    x_key = "k2_beaver_x", y_key = "k2_beaver_y",
    output_key = "k2_beaver_z", bound_x = "1048576",
    bound_y = "1048576", ring_bits = 63L, frac_bits = 20L))
  ss$.exact_gc_chisq_product$status <- "prepared"
  expect_error(.exact_gc_vecmul_manifest_policy(
    "chisq.cross.cell-product.v1", chisq_purpose, ss), "provenance")
})

test_that("Chisq exact product preparation is provenance-bound and replay exact", {
  session_id <- "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  ss <- new.env(parent = emptyenv())
  ss$.exact_gc_peer_binding_digest <- strrep("d", 64L)
  n <- 5L
  K <- 2L
  L <- 2L
  encode <- function(bytes) gsub(
    "[\r\n]", "", jsonlite::base64_enc(as.raw(bytes)))
  row_key <- "k2_onehot_row_fp"
  col_key <- "k2_onehot_peer_col_fp"
  ss[[row_key]] <- encode(rep(0L, 8L * n * K))
  ss[[col_key]] <- encode(rep(0L, 8L * n * L))
  ss$.dsvert_shared_onehot_provenance <- list()
  ss$.dsvert_shared_onehot_provenance[[row_key]] <- list(
    version = .DSVERT_SHARED_ONEHOT_PROVENANCE_VERSION,
    key = row_key, variable = "row", n = n, levels = K,
    ring_bits = 63L, frac_bits = 20L, source = "local",
    peer_name = NULL,
    value_digest = .dsvert_shared_onehot_digest(ss[[row_key]]))
  ss$.dsvert_shared_onehot_provenance[[col_key]] <- list(
    version = .DSVERT_SHARED_ONEHOT_PROVENANCE_VERSION,
    key = col_key, variable = "col", n = n, levels = L,
    ring_bits = 63L, frac_bits = 20L, source = "peer",
    peer_name = "site_b",
    value_digest = .dsvert_shared_onehot_digest(ss[[col_key]]))
  ss$.exact_gc_vecmul_manifests <- list()
  mint_calls <- 0L
  extract_calls <- 0L
  fake_handle <- strrep("A", 43L)
  fake_plan <- list(
    truncated_bound = "1048576", rounding_mode = "floor",
    raw_product_headroom = TRUE, output_headroom = TRUE)

  run <- function(...) testthat::with_mocked_bindings(
    .exact_gc_chisq_product_prepare_impl(...),
    .S = function(id) ss,
    .exact_gc_vecmul_party_context = function(state) {
      list(self_name = "site_a", peer_name = "site_b")
    },
    .dsvert_guard_min_agg_count = function(...) invisible(TRUE),
    .callMpcTool = function(command, args) {
      expect_identical(command, "k2-fp-extract-column")
      extract_calls <<- extract_calls + 1L
      list(result = encode(rep(extract_calls, 8L * n)))
    },
    .exact_gc_vecmul_mint_manifest = function(
        ss, session_id, producer, purpose, total_n, ...) {
      mint_calls <<- mint_calls + 1L
      ss$.exact_gc_vecmul_manifests[[fake_handle]] <- list(
        state = "fresh", plan = fake_plan)
      list(
        capability_id = .DSVERT_EXACT_GC_CAPABILITY,
        manifest_handle = fake_handle, context_hash = strrep("1", 64L),
        plan_id = strrep("2", 64L), ring_bits = 63L, frac_bits = 20L,
        backend = "direct-wide", bound_x = "1048576",
        bound_y = "1048576", max_chunk = 64L, total_n = total_n,
        numeric_policy_id = strrep("3", 64L))
    },
    .exact_gc_vecmul_validate_manifest_mac = function(...) invisible(TRUE),
    .package = "dsVert")

  args <- list(
    row_variable = "row", column_variable = "col",
    row_server = "site_a", column_server = "site_b",
    row_index = 1L, column_index = 1L, n = n,
    row_levels = K, column_levels = L, session_id = session_id)
  first <- do.call(run, args)
  expect_identical(first$producer, "chisq.cross.cell-product.v1")
  expect_identical(first$cell_index, 1L)
  expect_identical(first$bound_x, "1048576")
  expect_identical(first$truncated_bound, "1048576")
  expect_identical(mint_calls, 1L)
  expect_identical(extract_calls, 2L)
  expect_identical(do.call(run, args), first)
  expect_identical(mint_calls, 1L)
  expect_identical(extract_calls, 2L)
  expect_false(any(c(
    "x_key", "y_key", "output_key", "bound_x", "bound_y",
    "ring_bits", "frac_bits") %in%
    names(formals(exactGCChisqProductPrepareDS))))

  bad <- args
  bad$row_index <- 2L
  expect_error(do.call(run, bad), "fixed order")
  bad <- args
  bad$n <- Inf
  expect_error(do.call(run, bad), "row count")
  bad$n <- NaN
  expect_error(do.call(run, bad), "row count")
  bad <- args
  bad$row_levels <- 4097L
  expect_error(do.call(run, bad), "row levels")
  bad <- args
  bad$row_server <- "site_c"
  expect_error(do.call(run, bad), "pinned peer pair")

  ss$.exact_gc_chisq_product <- NULL
  ss[["k2_beaver_x"]] <- NULL
  ss[["k2_beaver_y"]] <- NULL
  ss$.dsvert_shared_onehot_provenance[[row_key]]$value_digest <- strrep("0", 64L)
  expect_error(do.call(run, args), "provenance")
})

test_that("GLM softplus producer accepts only a fixed stage and session", {
  session_id <- "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  ss <- new.env(parent = emptyenv())
  ss$k2_numeric_family <- "binomial"
  ss$k2_ring <- 127L
  ss$k2_x_n <- 19L
  invocation_id <- strrep("b", 32L)
  minted <- NULL
  result <- testthat::with_mocked_bindings(
    exactGCGLMSoftplusPrepareDS(7L, invocation_id, session_id),
    .S = function(id) {
      expect_identical(id, session_id)
      ss
    },
    .exact_gc_vecmul_mint_manifest = function(...) {
      minted <<- list(...)
      list(manifest_handle = strrep("A", 43L), total_n = 19L)
    },
    .package = "dsVert")
  expect_identical(result$manifest_handle, strrep("A", 43L))
  expect_identical(minted$producer, "glm.binomial-softplus.v1")
  expect_identical(minted$purpose,
                   paste0("glm.binomial-softplus.", invocation_id,
                          ".step-07"))
  expect_identical(minted$total_n, 19L)
  expect_false(any(c("x_key", "y_key", "output_key", "bound_x",
                     "bound_y") %in%
                   names(formals(exactGCGLMSoftplusPrepareDS))))
  expect_error(
    exactGCGLMSoftplusPrepareDS(37L, invocation_id, session_id), "stage")
  expect_error(
    exactGCGLMSoftplusPrepareDS(7L, "predictable", session_id), "invocation")
})

test_that("Chisq count accumulation is fixed-order, one-shot and retry exact", {
  session_id <- "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  ss <- new.env(parent = emptyenv())
  encode <- function(bytes) gsub(
    "[\r\n]", "", jsonlite::base64_enc(as.raw(bytes)))
  source_one <- encode(rep(1L, 8L * 5L))
  source_two <- encode(rep(2L, 8L * 5L))
  source_conflict <- encode(rep(3L, 8L * 5L))
  scalar_one <- encode(c(7L, rep(0L, 7L)))
  scalar_two <- encode(c(11L, rep(0L, 7L)))
  mpc_calls <- 0L
  arm_product <- function(source, cell_index) {
    handle <- paste0(strrep(as.character(cell_index), 42L), "A")
    batch <- paste0("op_", strrep(as.character(cell_index), 32L))
    purpose <- paste0(
      "chisq.cross.cell-product.", strrep("a", 24L), ".",
      sprintf("%04d", cell_index))
    ss[[.DSVERT_CHISQ_COUNT_SOURCE]] <- source
    ss$.exact_gc_chisq_product <- list(
      status = "prepared", cell_index = cell_index, total_cells = 2L,
      n = 5L, purpose = purpose, manifest_handle = handle,
      x_key = "k2_beaver_x", y_key = "k2_beaver_y",
      output_key = .DSVERT_CHISQ_COUNT_SOURCE)
    if (is.null(ss$.exact_gc_vecmul_manifests)) {
      ss$.exact_gc_vecmul_manifests <- list()
    }
    ss$.exact_gc_vecmul_manifests[[handle]] <- list(
      state = "consumed", producer = .DSVERT_CHISQ_PRODUCT_PRODUCER,
      purpose = purpose, claimed_batch = batch)
    if (is.null(ss$.exact_gc_vecmul_input_stages)) {
      ss$.exact_gc_vecmul_input_stages <- list()
    }
    ss$.exact_gc_vecmul_input_stages[[batch]] <- list(
      state = "complete", manifest_handle = handle,
      output_key = .DSVERT_CHISQ_COUNT_SOURCE,
      output_digest = .exact_gc_chisq_digest(source))
  }
  arm_product(source_one, 1L)

  testthat::with_mocked_bindings({
    first <- .exact_gc_chisq_accumulate_count_impl(
      1L, 2L, session_id)
    expect_identical(first$state, "collecting")
    expect_identical(mpc_calls, 1L)

    # The identical DSI retry is a pure receipt replay: it neither appends a
    # second scalar nor invokes the local reduction again.
    expect_identical(
      .exact_gc_chisq_accumulate_count_impl(1L, 2L, session_id), first)
    expect_identical(mpc_calls, 1L)

    arm_product(source_two, 2L)
    second <- .exact_gc_chisq_accumulate_count_impl(
      2L, 2L, session_id)
    expect_identical(second$state, "complete")
    expect_identical(mpc_calls, 2L)
    expect_identical(
      jsonlite::base64_dec(ss[[.DSVERT_CHISQ_COUNT_KEY]]),
      c(jsonlite::base64_dec(scalar_one), jsonlite::base64_dec(scalar_two)))
    expect_identical(
      .exact_gc_chisq_accumulate_count_impl(2L, 2L, session_id), second)
    expect_identical(mpc_calls, 2L)

    ss[[.DSVERT_CHISQ_COUNT_SOURCE]] <- source_conflict
    expect_error(
      .exact_gc_chisq_accumulate_count_impl(2L, 2L, session_id),
      "Conflicting retry")
    expect_identical(mpc_calls, 2L)
  }, .S = function(id) {
    expect_identical(id, session_id)
    ss
  }, .dsvert_guard_min_agg_count = function(...) invisible(TRUE),
  .exact_gc_vecmul_validate_manifest_mac = function(...) invisible(TRUE),
  .callMpcTool = function(command, args) {
    expect_identical(command, "k2-fp-sum")
    expect_identical(args$ring, "ring63")
    mpc_calls <<- mpc_calls + 1L
    list(sum_fp = if (mpc_calls == 1L) scalar_one else scalar_two)
  }, .package = "dsVert")

  fresh <- new.env(parent = emptyenv())
  fresh_arm <- function() {
    handle <- paste0(strrep("2", 42L), "A")
    batch <- paste0("op_", strrep("2", 32L))
    purpose <- paste0(
      "chisq.cross.cell-product.", strrep("a", 24L), ".0002")
    fresh[[.DSVERT_CHISQ_COUNT_SOURCE]] <- source_one
    fresh$.exact_gc_chisq_product <- list(
      status = "prepared", cell_index = 2L, total_cells = 2L, n = 5L,
      purpose = purpose, manifest_handle = handle,
      x_key = "k2_beaver_x", y_key = "k2_beaver_y",
      output_key = .DSVERT_CHISQ_COUNT_SOURCE)
    fresh$.exact_gc_vecmul_manifests <- list()
    fresh$.exact_gc_vecmul_manifests[[handle]] <- list(
      state = "consumed", producer = .DSVERT_CHISQ_PRODUCT_PRODUCER,
      purpose = purpose, claimed_batch = batch)
    fresh$.exact_gc_vecmul_input_stages <- list()
    fresh$.exact_gc_vecmul_input_stages[[batch]] <- list(
      state = "complete", manifest_handle = handle,
      output_key = .DSVERT_CHISQ_COUNT_SOURCE,
      output_digest = .exact_gc_chisq_digest(source_one))
  }
  fresh_arm()
  testthat::with_mocked_bindings(
    expect_error(
      .exact_gc_chisq_accumulate_count_impl(2L, 2L, session_id),
      "must start at cell one"),
    .S = function(id) fresh,
    .dsvert_guard_min_agg_count = function(...) invisible(TRUE),
    .exact_gc_vecmul_validate_manifest_mac = function(...) invisible(TRUE),
    .package = "dsVert")
})

test_that("checked vecmul contracts cover 4096/4097 and recompose 17 chunks", {
  session_id <- "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
  batch <- "op_99999999999999999999999999999999"
  policy_id <- strrep("a", 64L)
  plan_id <- strrep("d", 64L)
  plan <- list(
    version = "dsvert-exact-gc-mul-plan-v3", plan_id = plan_id,
    ring_bits = 127L, container_bits = 128L, frac_bits = 50L,
    bound_x = "9223372036854775807",
    bound_y = "9223372036854775807",
    truncated_bound = "75557863725914323402797",
    rounding_mode = "floor",
    backend = "ring127-ot", max_chunk = 256L,
    raw_product_headroom = "1", output_headroom = "1")
  contract_ss <- new.env(parent = emptyenv())
  contract_ss$.exact_gc_vecmul_input_stages <- list()
  make_contracts <- function(total_n) {
    contract_ss$.exact_gc_vecmul_input_stages[[batch]] <- list(
      state = "staged", total_n = total_n, policy_id = policy_id,
      producer = "session.bound-product.v2",
      purpose = .DSVERT_EXACT_GC_CHECKED_MUL_PURPOSE, local_mac = strrep("c", 64L),
      context_hash = strrep("b", 64L), plan = plan)
    count <- as.integer(ceiling(
      total_n / plan$max_chunk))
    lapply(seq_len(count), function(index) {
      n <- as.integer(min(
        plan$max_chunk,
        total_n - (index - 1L) * plan$max_chunk))
      operation_id <- .exact_gc_checked_mul_chunk_operation(
        batch, index, count, policy_id, plan_id)
      .exact_gc_checked_mul_contract(
        contract_ss, batch, operation_id, n, total_n, index, count,
        policy_id, plan_id)
    })
  }
  contracts_4096 <- make_contracts(4096L)
  contracts_4097 <- make_contracts(4097L)
  expect_length(contracts_4096, 16L)
  expect_true(all(vapply(contracts_4096, `[[`, integer(1L), "n") == 256L))
  expect_length(contracts_4097, 17L)
  expect_true(all(vapply(contracts_4097[1:16], `[[`, integer(1L), "n") ==
                    256L))
  expect_identical(contracts_4097[[17L]]$n, 1L)
  expect_identical(contracts_4097[[17L]]$offset, 4096L)
  expect_identical(anyDuplicated(vapply(
    contracts_4097, `[[`, character(1L), "operation_id")), 0L)
  contract_ss$.exact_gc_vecmul_input_stages[[batch]]$total_n <- 4097L
  expect_error(.exact_gc_checked_mul_contract(
    contract_ss, batch, contracts_4097[[1L]]$operation_id, 255L, 4097L,
    1L, 17L, policy_id, plan_id), "chunk contract")
  expect_error(.exact_gc_checked_mul_contract(
    contract_ss, batch, contracts_4097[[1L]]$operation_id, 1L, 4097L,
    17L, 17L, policy_id, plan_id), "chunk contract")

  # Recomposition is tested without pretending to execute 17 expensive
  # circuits here. Ring127 n=256 protocol/resource bounds live in
  # the Go suite; the two-peer real-worker test above covers the full protocol.
  ss <- new.env(parent = emptyenv())
  ss$.exact_gc_outputs <- list()
  ss$.exact_gc_ops <- new.env(parent = emptyenv())
  ss$.exact_gc_checked_mul_stages <- list()
  ss$.exact_gc_checked_mul_validity <- list()
  ss$.exact_gc_checked_mul_commits <- list()
  ss$.exact_gc_checked_mul_chunks <- list()
  ss$.exact_gc_vecmul_input_stages <- list()
  destination <- "checked_product_4097"
  ss$.exact_gc_vecmul_input_stages[[batch]] <- list(
    state = "staged", session_id = session_id,
    batch_operation_id = batch,
    purpose = .DSVERT_EXACT_GC_CHECKED_MUL_PURPOSE,
    policy_id = policy_id, output_key = destination, total_n = 4097L,
    producer = "session.bound-product.v2",
      purpose = .DSVERT_EXACT_GC_CHECKED_MUL_PURPOSE, local_mac = strrep("c", 64L), plan = plan,
    context_hash = strrep("b", 64L), output_previous_digest = "absent",
    output_digest = NULL)
  batch_keys <- .exact_gc_checked_mul_keys(batch)
  ss[[batch_keys$x]] <- "retained-x"
  ss[[batch_keys$y]] <- "retained-y"

  expected <- vector("list", length(contracts_4097))
  commit_contract <- function(contract) {
    keys <- .exact_gc_checked_mul_keys(contract$operation_id)
    share_raw <- raw(16L * contract$n)
    share_raw[seq.int(1L, length(share_raw), by = 16L)] <-
      as.raw(contract$chunk_index %% 128L)
    expected[[contract$chunk_index]] <<- share_raw
    share <- gsub("[\r\n]", "", jsonlite::base64_enc(share_raw))
    context_hash <- digest::digest(
      contract$operation_id, algo = "sha256", serialize = FALSE)
    ss$.exact_gc_checked_mul_stages[[contract$operation_id]] <- list(
      contract = contract, input_context_hash = strrep("b", 64L),
      source_digest = strrep("c", 64L))
    ss$.exact_gc_checked_mul_validity[[contract$operation_id]] <- list(
      valid = TRUE)
    state <- new.env(parent = emptyenv())
    state$status <- "complete"
    state$session_id <- session_id
    state$operation_id <- contract$operation_id
    state$output_key <- keys$output
    state$context_hash <- context_hash
    state$operation <- "mul-truncate-checked"
    state$purpose <- contract$purpose
    state$ring_bits <- 127L
    state$frac_bits <- 50L
    state$vector_len <- contract$n
    state$output_kind <- "checked-ring-share"
    state$source_producer <- .DSVERT_EXACT_GC_CHECKED_MUL_PRODUCER
    state$spool <- NULL
    ss$.exact_gc_ops[[contract$operation_id]] <- state
    ss$.exact_gc_outputs[[keys$output]] <- list(
      operation_id = contract$operation_id,
      operation = "mul-truncate-checked", purpose = contract$purpose,
      source_producer = .DSVERT_EXACT_GC_CHECKED_MUL_PRODUCER,
      kind = "checked-ring-share", share = share, ring_bits = 127L,
      frac_bits = 50L, vector_len = contract$n,
      context_hash = context_hash)
    testthat::with_mocked_bindings(
      .exact_gc_checked_mul_commit_impl(
        contract$n, contract$total_n, contract$chunk_index,
        contract$chunk_count, batch, session_id, contract$operation_id,
        policy_id, plan_id),
      .S = function(session_id) ss, .package = "dsVert")
  }
  states <- vapply(contracts_4097, function(contract) {
    commit_contract(contract)$state
  }, character(1L))
  expect_true(all(states[1:16] == "partial"))
  expect_identical(states[[17L]], "committed")
  expect_identical(jsonlite::base64_dec(ss[[destination]]), do.call(c, expected))
  expect_null(ss[[batch_keys$x]])
  expect_null(ss[[batch_keys$y]])
  expect_identical(
    ss$.exact_gc_vecmul_input_stages[[batch]]$state, "complete")
  # A cross-peer fan-out can fail after only one peer completed locally. Its
  # best-effort abort must roll that lone destination share back as well.
  .exact_gc_checked_mul_abort_batch(ss, batch)
  expect_null(ss[[destination]])
  expect_identical(
    ss$.exact_gc_vecmul_input_stages[[batch]]$state, "aborted")
})
