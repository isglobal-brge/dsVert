test_that("resident worker handles keep arithmetic private and bind the analysis", {
  storage <- new.env(parent = emptyenv())
  testthat::local_mocked_bindings(.session_storage = function() storage)
  withr::local_options(list(dsvert.mpc.worker = TRUE))
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  ss <- new.env(parent = emptyenv()); ss$.session_id <- "resident-test-A"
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
  withr::local_options(list(dsvert.mpc.worker = TRUE))
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  ss <- new.env(parent = emptyenv()); ss$.session_id <- "resident-crash"
  fp <- .dsvert_share_call(ss, "k2-float-to-fp", list(values = c(.1,.2), ring = "ring127"))$fp_data
  storage$.runtime_worker$process$kill()
  storage$.runtime_worker$process$wait(timeout = 1000)
  expect_error(.dsvert_share_info(ss, fp), "share state was lost")
  expect_true(storage$.runtime_failed)
  expect_null(storage$.runtime_worker)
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
