test_that("session lifetime is based on durable progress, not total age", {
  storage <- new.env(parent = emptyenv())
  session <- new.env(parent = emptyenv())
  session$.session_id <- "lease_active"
  session$.created_at <- 100
  session$.last_activity <- 100
  storage$lease_active <- session
  clock <- 100

  testthat::with_mocked_bindings({
    # Each update is durable protocol progress.  The total lifetime exceeds
    # the lease, but no idle interval does.
    clock <- clock + .SESSION_TTL_SECONDS - 1
    .session_progress(session)
    .reap_expired_sessions(storage)
    expect_true(exists("lease_active", envir = storage, inherits = FALSE))

    clock <- clock + .SESSION_TTL_SECONDS - 1
    .session_progress(session)
    .reap_expired_sessions(storage)
    expect_gt(clock - session$.created_at, .SESSION_TTL_SECONDS)
    expect_true(exists("lease_active", envir = storage, inherits = FALSE))

    # Resolving/polling an existing session is deliberately read-only and
    # cannot renew the lease.
    progress_at <- session$.last_activity
    clock <- clock + .SESSION_TTL_SECONDS
    expect_identical(.S("lease_active"), session)
    expect_identical(session$.last_activity, progress_at)
    .reap_expired_sessions(storage)
    expect_true(exists("lease_active", envir = storage, inherits = FALSE))

    clock <- clock + 1
    .reap_expired_sessions(storage)
    expect_false(exists("lease_active", envir = storage, inherits = FALSE))
  },
  .session_now = function() clock,
  .session_storage = function() storage,
  .package = "dsVert")
})

test_that("session progress timestamps cannot roll the lease backwards", {
  session <- new.env(parent = emptyenv())
  session$.last_activity <- 200

  expect_identical(.session_progress(session, 199), 200)
  expect_identical(session$.last_activity, 200)
  expect_error(.session_progress(session, NA_real_), "timestamp")
  expect_error(.session_progress(list(), 201), "target")
})

test_that("resource registry releases many expired session owners", {
  storage <- new.env(parent = emptyenv())
  baseline <- names(.dsvert_resource_registry$sessions)
  clock <- 1000
  ids <- vapply(seq_len(100L), function(index) {
    sprintf("%08x-0000-4000-8000-%012x", index, index)
  }, character(1L))
  terminal_id <- "ffffffff-ffff-4fff-8fff-ffffffffffff"

  testthat::with_mocked_bindings({
    for (session_id in ids) .S(session_id)
    registered <- setdiff(
      names(.dsvert_resource_registry$sessions), baseline)
    expect_length(registered, length(ids))

    clock <- clock + .SESSION_TTL_SECONDS + 1
    terminal <- .S(terminal_id)
    expect_true(is.environment(terminal))
    expect_false(any(ids %in% ls(storage, all.names = TRUE)))
    expect_length(setdiff(
      names(.dsvert_resource_registry$sessions), baseline), 1L)

    .cleanup_session(terminal_id)
    expect_setequal(names(.dsvert_resource_registry$sessions), baseline)
  },
  .session_now = function() clock,
  .session_storage = function() storage,
  .package = "dsVert")
})
