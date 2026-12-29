test_that("federation reads the server privacy option and its default", {
  withr::local_options(list(datashield.privacyControlLevel = NULL,
    default.datashield.privacyControlLevel = NULL))
  expect_identical(.vert_privacy_level(), "banana")
  options(default.datashield.privacyControlLevel = "non-permissive")
  expect_identical(.vert_privacy_level(), "non-permissive")
  for (level in c("permissive", "avocado", "banana", "carrot", "non-permissive")) {
    options(datashield.privacyControlLevel = level)
    expect_identical(.vert_privacy_level(), level)
  }
  for (level in list("unknown", "", NA_character_, 1, c("banana", "permissive"))) {
    options(datashield.privacyControlLevel = level)
    expect_error(.vert_privacy_level(), "Invalid datashield.privacyControlLevel", fixed = TRUE)
  }
})

test_that("hello sends the server privacy level without a client override", {
  env <- new.env(parent = environment(vertHelloDS))
  env$.validate_session_id <- function(...) NULL
  owner <- new.env(parent = emptyenv())
  env$.session_storage <- function() owner
  env$.dsvert_state_root <- function() "test-state"
  sent <- NULL
  env$.callMpcTool <- function(command, input) { sent <<- input; list(hello = "signed") }
  hello <- vertHelloDS
  environment(hello) <- env
  withr::local_options(list(datashield.privacyControlLevel = "carrot"))
  expect_identical(hello("D", "id", "test")$hello, "signed")
  expect_identical(sent$PrivacyLevel, "carrot")
  expect_false("privacy" %in% names(formals(hello)))
})

test_that("changing privacy level destroys resident worker state before computing", {
  env <- new.env(parent = environment(.dsvert_mpc_worker_call))
  owner <- new.env(parent = emptyenv())
  worker <- new.env(parent = emptyenv())
  worker$process <- list(is_alive = function() TRUE)
  worker$binary <- "same"
  worker$resident_seen <- TRUE
  worker$privacy_level <- "banana"
  owner$.runtime_worker <- worker
  env$.session_storage <- function() owner
  env$.dsvert_mpc_binary_identity <- function(...) "same"
  env$.dsvert_mpc_worker_stop <- function(owner) owner$.runtime_worker <- NULL
  call_worker <- .dsvert_mpc_worker_call
  environment(call_worker) <- env
  withr::local_options(list(datashield.privacyControlLevel = "non-permissive"))
  expect_error(call_worker("binary", "chain", list(Action = "compute"), TRUE),
    "privacyControlLevel changed", fixed = TRUE)
  expect_true(owner$.runtime_failed)
  expect_null(owner$.runtime_worker)
})
