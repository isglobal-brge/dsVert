test_that("resident worker handles keep arithmetic private and bind the analysis", {
  storage <- new.env(parent = emptyenv())
  testthat::local_mocked_bindings(.session_storage = function() storage)
  withr::local_options(list(dsvert.mpc.worker = TRUE))
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  ss <- new.env(parent = emptyenv()); ss$.session_id <- "resident-test-A"
  setup <- .dsvert_share_call(ss, "k2-iknp-base-receiver-setup", list())
  expect_match(setup$receiver_state, "^dsvh1_")
  expect_gt(.dsvert_share_info(ss, setup$receiver_state)$bytes, 0L)
  expect_false(.dsvert_share_handle(setup$public_setup))
  input <- list(values = c(-.25, .5, 1.125), ring = "ring127", frac_bits = 50L)
  fp <- .dsvert_share_call(ss, "k2-float-to-fp", input)$fp_data
  expect_match(fp, "^dsvh1_[0-9a-f]{64}_[0-9a-f]{64}$")
  expect_identical(.dsvert_share_info(ss, fp)$bytes, 48L)
  doubled <- .dsvert_share_call(ss, "k2-fp-add", list(a = fp, b = fp,
    ring = "ring127", frac_bits = 50L))$result
  actual <- .dsvert_share_call(ss, "k2-fp-sum", list(fp_data = doubled, ring = "ring127"))$sum_fp
  ordinary <- .callMpcTool("k2-float-to-fp", modifyList(input, list(values = input$values*2)))$fp_data
  expected <- .callMpcTool("k2-fp-sum", list(fp_data = ordinary, ring = "ring127"))$sum_fp
  expect_identical(actual, expected)
  # A second analysis in the same authenticated login cannot reuse a handle.
  other <- new.env(parent = emptyenv()); other$.session_id <- "resident-test-B"
  expect_error(.dsvert_share_info(other, fp), "Runtime command failed")
  expect_true(storage$.runtime_failed)
  expect_error(.dsvert_share_info(ss, fp), "fresh DataSHIELD login")
})

test_that("worker loss never silently recreates resident state", {
  storage <- new.env(parent = emptyenv())
  testthat::local_mocked_bindings(.session_storage = function() storage)
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  # The trusted list is resident worker state, as federations and models are.
  expect_identical(.callMpcTool("trust", list(values = list()))$keys, list())
  expect_true(storage$.runtime_worker$resident_seen)
  storage$.runtime_worker$process$kill()
  storage$.runtime_worker$process$wait(timeout = 1000)
  expect_error(.callMpcTool("trust", list(values = list())), "share state was lost")
  expect_true(storage$.runtime_failed)
  expect_null(storage$.runtime_worker)
  expect_error(.callMpcTool("trust", list(values = list())), "fresh DataSHIELD login")
})

test_that("closing a resident analysis invalidates its handles", {
  storage <- new.env(parent = emptyenv())
  testthat::local_mocked_bindings(.session_storage = function() storage)
  withr::local_options(list(dsvert.mpc.worker = TRUE))
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  ss <- new.env(parent = emptyenv()); ss$.session_id <- "resident-close"
  fp <- .dsvert_share_call(ss, "k2-float-to-fp", list(values = c(.1,.2), ring = "ring127"))$fp_data
  expect_true(.dsvert_share_request(ss, "close")$closed)
  expect_error(.dsvert_share_info(ss, fp), "Runtime command failed")
})

test_that("sealed resident transfers preserve bytes and isolate analysis cleanup", {
  storage <- new.env(parent = emptyenv())
  testthat::local_mocked_bindings(.session_storage = function() storage)
  withr::local_options(list(dsvert.mpc.worker = TRUE))
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  sender <- new.env(parent = emptyenv()); sender$.session_id <- "resident-sender"
  receiver <- new.env(parent = emptyenv()); receiver$.session_id <- "resident-receiver"
  keys <- .callMpcTool("transport-keygen", list())
  values <- as.raw(0:255)
  input <- .dsvert_share_import(sender, jsonlite::base64_enc(values))
  expected <- .dsvert_share_info(sender, input)
  for (legacy_text in c(FALSE, TRUE)) {
    sealed <- .dsvert_share_seal(sender, input, keys$public_key, text = legacy_text)
    opened <- .dsvert_share_open(receiver, sealed, keys$secret_key, text = legacy_text)
    expect_match(opened, "^dsvh1_")
    expect_identical(.dsvert_share_info(receiver, opened), expected)
  }
  expect_true(.dsvert_share_request(sender, "close")$closed)
  expect_identical(.dsvert_share_info(receiver, opened), expected)
  # Authentication rejects altered ciphertext without exposing decrypted bytes.
  damaged <- jsonlite::base64_dec(sealed)
  damaged[[length(damaged)]] <- as.raw(bitwXor(as.integer(tail(damaged, 1L)), 1L))
  expect_error(.dsvert_share_open(receiver, jsonlite::base64_enc(damaged),
    keys$secret_key, text = TRUE), "Runtime command failed")
  expect_true(storage$.runtime_failed)
})

test_that("binary bundles transfer named vectors without exporting their shares", {
  storage <- new.env(parent = emptyenv())
  testthat::local_mocked_bindings(.session_storage = function() storage)
  withr::local_options(list(dsvert.mpc.worker = TRUE))
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  sender <- new.env(parent = emptyenv()); sender$.session_id <- "gram-sender"
  receiver <- new.env(parent = emptyenv()); receiver$.session_id <- "gram-receiver"
  keys <- .callMpcTool("transport-keygen", list())
  input <- list(x = .dsvert_share_import(sender, jsonlite::base64_enc(as.raw(0:255))),
    y = .dsvert_share_import(sender, jsonlite::base64_enc(as.raw(255:0))))
  expected <- lapply(input, function(x) .dsvert_share_info(sender, x))
  sealed <- .dsvert_share_seal_bundle(sender, input, keys$public_key)
  output <- .dsvert_share_open_bundle(receiver, sealed, keys$secret_key)
  expect_identical(names(output), names(input))
  expect_true(all(vapply(output, .dsvert_share_handle, logical(1L))))
  expect_identical(lapply(output, function(x) .dsvert_share_info(receiver, x)), expected)
  expect_silent(.dsvert_share_drop(sender, input))
  receiver$lmm_gram_resident <- TRUE
  receiver$lmm_gram_ring <- "ring127"; receiver$lmm_gram_n <- 16L
  expect_silent(.lmm_gram_validate_vectors(receiver, output))
  receiver$lmm_gram_n <- 15L
  expect_error(.lmm_gram_validate_vectors(receiver, output), "share shape")
  # Erasing one analysis's temporary inputs leaves its peer's copy intact.
  expect_identical(lapply(output, function(x) .dsvert_share_info(receiver, x)), expected)
})

test_that("Gram closure rejects inputs or arithmetic changed after its first round", {
  ss <- new.env(parent = emptyenv())
  ss$peer_transport_pks <- list(peer = "pinned")
  ss$lmm_gram_col_x <- "original-x"; ss$lmm_gram_col_y <- "original-y"
  ss$lmm_gram_n <- 24L; ss$lmm_gram_ring <- "ring63"
  ss$lmm_gram_pending <- list(x_col = "x", y_col = "y", x = "original-x",
    y = "original-y", n = 24L, ring = "ring63", frac_bits = 20L)
  consumed <- FALSE
  testthat::local_mocked_bindings(.S = function(...) ss,
    .blob_consume = function(...) { consumed <<- TRUE; NULL })
  close <- function(...) dsvertLMMGramR2DS(TRUE, "x", "y", session_id = "test", ...)
  ss$lmm_gram_col_x <- "replacement"
  expect_error(close(), "inputs changed")
  expect_false(consumed)
  ss$lmm_gram_col_x <- "original-x"; ss$lmm_gram_n <- 23L
  expect_error(close(), "inputs changed")
  expect_false(consumed)
  ss$lmm_gram_n <- 24L
  expect_error(close(ring = "ring127"), "inputs changed")
  expect_error(close(frac_bits = 19L), "inputs changed")
  expect_false(consumed)
  expect_error(close(), "peer masked blob missing")
  expect_true(consumed)
})
