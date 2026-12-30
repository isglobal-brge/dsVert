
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
    .dsvert_test_production_gate("vertModelDS"))
  expect_identical(calls, 1L)
})
