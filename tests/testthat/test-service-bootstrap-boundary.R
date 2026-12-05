test_that("the first production remote boundary initializes service state once", {
  calls <- 0L
  testthat::local_mocked_bindings(
    .dsvert_identity_test_mode = function() FALSE,
    .dsvert_initialize_service_state = function() {
      calls <<- calls + 1L
      invisible(NULL)
    },
    .package = "dsVert")
  rm(list = ls(.dsvert_service_bootstrap_state, all.names = TRUE),
     envir = .dsvert_service_bootstrap_state)
  on.exit(rm(
    list = ls(.dsvert_service_bootstrap_state, all.names = TRUE),
    envir = .dsvert_service_bootstrap_state), add = TRUE)

  expect_invisible(.dsvert_ensure_service_state())
  expect_invisible(.dsvert_ensure_service_state())
  expect_identical(calls, 1L)
  expect_true(isTRUE(.dsvert_service_bootstrap_state$ready))
})

test_that("a failed service bootstrap is retried and never marked ready", {
  calls <- 0L
  testthat::local_mocked_bindings(
    .dsvert_identity_test_mode = function() FALSE,
    .dsvert_initialize_service_state = function() {
      calls <<- calls + 1L
      if (calls == 1L) stop("transient bootstrap failure", call. = FALSE)
      invisible(NULL)
    },
    .package = "dsVert")
  rm(list = ls(.dsvert_service_bootstrap_state, all.names = TRUE),
     envir = .dsvert_service_bootstrap_state)
  on.exit(rm(
    list = ls(.dsvert_service_bootstrap_state, all.names = TRUE),
    envir = .dsvert_service_bootstrap_state), add = TRUE)

  expect_error(.dsvert_ensure_service_state(), "transient bootstrap failure")
  expect_false(isTRUE(.dsvert_service_bootstrap_state$ready))
  expect_false(isTRUE(.dsvert_service_bootstrap_state$initializing))
  expect_invisible(.dsvert_ensure_service_state())
  expect_identical(calls, 2L)
  expect_true(isTRUE(.dsvert_service_bootstrap_state$ready))
})

test_that("package tests do not materialize deployment service state", {
  calls <- 0L
  testthat::local_mocked_bindings(
    .dsvert_identity_test_mode = function() TRUE,
    .dsvert_initialize_service_state = function() {
      calls <<- calls + 1L
      stop("test mode must not initialize deployment secrets", call. = FALSE)
    },
    .package = "dsVert")
  rm(list = ls(.dsvert_service_bootstrap_state, all.names = TRUE),
     envir = .dsvert_service_bootstrap_state)
  on.exit(rm(
    list = ls(.dsvert_service_bootstrap_state, all.names = TRUE),
    envir = .dsvert_service_bootstrap_state), add = TRUE)

  expect_invisible(.dsvert_ensure_service_state())
  expect_identical(calls, 0L)
  expect_false(isTRUE(.dsvert_service_bootstrap_state$ready))
})

test_that("configure never materializes deployment service state", {
  skip_on_os("windows")
  root <- withr::local_tempdir(pattern = "dsvert-configure-boundary-")
  go <- Sys.which("go")
  skip_if(!nzchar(go), "Go is required to exercise the configure build")
  cache <- system2(go, c("env", "GOCACHE"), stdout = TRUE)
  modules <- system2(go, c("env", "GOMODCACHE"), stdout = TRUE)
  state <- file.path(root, "service-state")
  source_configure <- .dsvert_test_package_file("configure", source_only = TRUE)
  source_root <- dirname(source_configure)
  build_root <- file.path(root, "build")
  dir.create(file.path(build_root, "inst", "bin", "obsolete"), recursive = TRUE)
  dir.create(file.path(build_root, "tools"))
  file.copy(source_configure, file.path(build_root, "configure"))
  file.copy(file.path(source_root, "inst", "dsvert-mpc"),
            file.path(build_root, "inst"), recursive = TRUE)
  file.copy(file.path(source_root, "tools", "runtime-manifest.R"),
            file.path(build_root, "tools"))
  writeLines("stale executable", file.path(build_root, "inst", "bin", "obsolete", "runtime"))
  configure <- file.path(build_root, "configure")

  status <- withr::with_envvar(
    c(DSVERT_STATE_DIR = state, GOCACHE = cache, GOMODCACHE = modules, DSVERT_BUILD_GO = go, R_HOME = R.home()),
    system2("sh", configure, stdout = TRUE, stderr = TRUE))

  expect_identical(attr(status, "status", exact = TRUE), NULL)
  created <- list.files(root, recursive = TRUE, all.files = TRUE)
  expect_false(any(grepl("identity[.]seed|transient-sessions", created)))
  expect_false(dir.exists(state))
  expect_false(dir.exists(file.path(build_root, "inst", "bin", "obsolete")))
  expect_length(list.files(file.path(build_root, "inst", "bin"), recursive = TRUE), 2L)
})


test_that("every production release gate crosses the service bootstrap", {
  calls <- 0L
  testthat::local_mocked_bindings(
    .dsvert_ensure_service_state = function() {
      calls <<- calls + 1L
      invisible(NULL)
    },
    .package = "dsVert")

  # setup-security-gate.R installs a compatibility gate for historical unit
  # tests. Exercise the saved production closure here so this assertion covers
  # the actual allowlist boundary rather than that test-wide replacement.
  expect_invisible(
    .dsvert_test_production_gate("dsvertSecurityProfileDS"))
  expect_identical(calls, 1L)
})
