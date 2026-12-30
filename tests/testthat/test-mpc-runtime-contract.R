.runtime_contract_source_dir <- function() {
  candidates <- file.path(
    .dsvert_test_source_roots(), "inst", "dsvert-mpc")
  candidates <- candidates[file.exists(file.path(candidates, "main.go"))]
  if (!length(candidates)) return(NA_character_)
  normalizePath(candidates[[1L]], mustWork = TRUE)
}

test_that("mere executable presence and an old version command are rejected", {
  skip_on_os("windows")
  fake <- tempfile("dsvert-mpc-old-")
  writeLines(c(
    "#!/bin/sh",
    "if [ \"$1\" = \"version\" ]; then",
    "  printf '{\"version\":\"1.0.0\"}\\n'",
    "  exit 0",
    "fi",
    "printf '{\"error\":\"Unknown command\"}\\n'",
    "exit 1"), fake)
  Sys.chmod(fake, mode = "0700")
  on.exit(unlink(fake, force = TRUE), add = TRUE)
  # The only override is the development harness variable; there is no R option.
  withr::local_envvar(DSVERT_MPC_BINARY = fake)

  expect_true(file.exists(fake))
  expect_false(mpcAvailable())
  expect_error(mpcVersion(), "Incompatible dsvert-mpc runtime")
  expect_error(
    .callMpcTool("version", list()),
    "Incompatible dsvert-mpc runtime")
})

test_that("an explicit missing runtime override never silently falls back", {
  missing <- tempfile("dsvert-mpc-does-not-exist-")
  withr::local_envvar(DSVERT_MPC_BINARY = missing)
  expect_error(.findMpcBinary(), "native worker executable is unavailable")
  expect_false(mpcAvailable())
  withr::local_envvar(DSVERT_MPC_BINARY = tempdir())
  expect_error(.findMpcBinary(), "native worker executable is unavailable")
})

test_that("the retired dsvert.mpc_binary option selects no runtime", {
  missing <- tempfile("dsvert-mpc-option-")
  withr::local_envvar(DSVERT_MPC_BINARY = NA)
  withr::local_options(dsvert.mpc_binary = missing, default.dsvert.mpc_binary = missing)
  path <- tryCatch(.findMpcBinary(), error = function(e) "")
  expect_false(identical(path, missing))
})

test_that("runtime discovery never repairs unsafe executable permissions", {
  skip_on_os("windows")
  binary <- tempfile("dsvert-mpc-not-executable-")
  writeBin(charToRaw("not executable"), binary)
  Sys.chmod(binary, mode = "0600")
  on.exit(unlink(binary, force = TRUE), add = TRUE)
  withr::local_envvar(DSVERT_MPC_BINARY = binary)

  expect_error(.findMpcBinary(), "not executable")
  expect_true(file.access(binary, mode = 1L) != 0L)
})

test_that("old-API, malformed or incomplete manifests fail closed", {
  old <- list(
    schema_version = 1L,
    protocol_version = "dsvert-mpc-runtime-v1",
    runtime_version = "1.1.0",
    api_version = "1.1.0",
    capabilities = list())
  expect_error(
    .dsvert_mpc_validate_runtime_manifest(old),
    "unsupported manifest schema or API version")
  expect_error(
    .dsvert_mpc_validate_runtime_manifest("not-a-manifest"),
    "unsupported manifest schema or API version")

  testthat::local_mocked_bindings(
    .callMpcTool = function(...) old,
    # A preceding exact-GC test may already have cached the packaged runtime
    # identity.  This test exercises malformed-manifest handling, so bypass
    # that valid cache explicitly instead of depending on file order.
    .dsvert_mpc_cached_manifest = function(...) NULL,
    .package = "dsVert")
  expect_false(mpcAvailable())
})

test_that("a validated manifest is cached only for one executable identity", {
  binary <- tempfile("dsvert-mpc-manifest-cache-")
  writeBin(charToRaw("runtime-v1"), binary)
  on.exit(unlink(binary, force = TRUE), add = TRUE)
  cache_key <- normalizePath(binary, mustWork = TRUE)
  on.exit(if (exists(cache_key, envir = .dsvert_mpc_compatibility_cache,
                     inherits = FALSE)) {
    rm(list = cache_key, envir = .dsvert_mpc_compatibility_cache)
  }, add = TRUE)
  probes <- 0L
  sentinel <- list(runtime_version = "sentinel")
  testthat::local_mocked_bindings(
    .findMpcBinary = function() binary,
    .callMpcTool = function(command, input_data) {
      expect_identical(command, "runtime-capabilities")
      expect_identical(input_data, list())
      probes <<- probes + 1L
      sentinel
    },
    .dsvert_mpc_validate_runtime_manifest = function(value) value,
    .package = "dsVert")

  expect_identical(.dsvert_mpc_runtime_manifest(), sentinel)
  expect_identical(.dsvert_mpc_runtime_manifest(), sentinel)
  expect_identical(
    .dsvert_mpc_require_compatible_binary(binary), sentinel)
  expect_identical(probes, 1L)

  connection <- file(binary, open = "ab")
  writeBin(as.raw(0L), connection)
  close(connection)
  expect_identical(.dsvert_mpc_runtime_manifest(), sentinel)
  expect_identical(probes, 2L)
})

test_that("packaged artifacts are checksum verified with drift invalidation", {
  root <- withr::local_tempdir(pattern = "dsvert-packaged-runtime-")
  relative_path <- "linux-amd64/dsvert-mpc"
  binary <- file.path(root, relative_path)
  dir.create(dirname(binary), recursive = TRUE)
  writeBin(charToRaw("known packaged runtime"), binary)

  hashes <- stats::setNames(
    rep(paste(rep("0", 64L), collapse = ""),
        length(.DSVERT_MPC_PACKAGED_PATHS)),
    .DSVERT_MPC_PACKAGED_PATHS)
  hashes[[relative_path]] <- digest::digest(
    file = binary, algo = "sha256", serialize = FALSE)
  writeLines(paste(hashes, names(hashes), sep = "  "),
             file.path(root, "SHA256SUMS"), useBytes = TRUE)

  expect_true(.dsvert_mpc_verify_packaged_binary(
    binary, root, relative_path))
  cache_key <- normalizePath(binary, mustWork = TRUE)
  expect_true(exists(cache_key, envir = .dsvert_mpc_integrity_cache,
                     inherits = FALSE))
  cached <- get(cache_key, envir = .dsvert_mpc_integrity_cache,
                inherits = FALSE)
  expect_true(.dsvert_mpc_verify_packaged_binary(
    binary, root, relative_path))
  expect_identical(
    get(cache_key, envir = .dsvert_mpc_integrity_cache, inherits = FALSE),
    cached)

  # Source installations ship only the binary built for this platform.
  writeLines(paste(hashes[[relative_path]], relative_path, sep="  "),
    file.path(root,"SHA256SUMS"))
  expect_true(.dsvert_mpc_verify_packaged_binary(binary,root,relative_path))

  connection <- file(binary, open = "ab")
  writeBin(as.raw(0L), connection)
  close(connection)
  expect_error(
    .dsvert_mpc_verify_packaged_binary(binary, root, relative_path),
    "SHA-256 mismatch")
  expect_false(exists(cache_key, envir = .dsvert_mpc_integrity_cache,
                      inherits = FALSE))
})

test_that("missing or malformed packaged checksum manifests fail closed", {
  root <- withr::local_tempdir(pattern = "dsvert-bad-checksums-")
  expect_error(
    .dsvert_mpc_packaged_checksums(root),
    "missing regular SHA256SUMS")
  writeLines("not a checksum", file.path(root, "SHA256SUMS"))
  expect_error(
    .dsvert_mpc_packaged_checksums(root),
    "malformed SHA256SUMS")
})


test_that("release Makefile pins reproducible pure-Go flags", {
  source_dir <- .runtime_contract_source_dir()
  skip_if(is.na(source_dir), "Go runtime source tree is unavailable")
  package_description <- read.dcf(.dsvert_test_package_file(
    "DESCRIPTION", source_only = TRUE), fields = "Version")[[1L]]
  expect_identical(package_description, .DSVERT_MPC_RUNTIME_VERSION)
  makefile <- paste(readLines(file.path(source_dir, "Makefile"), warn = FALSE),
                    collapse = "\n")
  expect_match(makefile, "VERSION = 1\\.4\\.2\\.9002")
  expect_match(
    makefile, "GO_VERSION_REQUIRED = go1\\.26\\.4")
  expect_match(makefile, "deps: check-go-version", fixed = TRUE)
  expect_match(makefile, "go env GOVERSION", fixed = TRUE)
  expect_match(makefile, "CGO_ENABLED=0", fixed = TRUE)
  expect_match(makefile, "-trimpath", fixed = TRUE)
  expect_match(makefile, "-buildvcs=false", fixed = TRUE)
  expect_match(makefile, "-buildid=", fixed = TRUE)
  expect_match(makefile, "main.runtimeVersion=$(VERSION)", fixed = TRUE)
  expect_match(makefile, "checksums:", fixed = TRUE)
  expect_match(makefile, "SHA256SUMS.tmp", fixed = TRUE)
  expect_match(makefile, "test -x", fixed = TRUE)
  expect_false(grepl("go mod tidy", makefile, fixed = TRUE))

  make <- Sys.which("make")
  if (nzchar(make) && .Platform$OS.type != "windows") {
    fake_bin <- withr::local_tempdir(pattern = "dsvert-fake-go-")
    fake_go <- file.path(fake_bin, "go")
    writeLines(c("#!/bin/sh", "printf 'go0.0.0\\n'"), fake_go)
    Sys.chmod(fake_go, mode = "0700")
    rejected <- withr::with_envvar(c(
      PATH = paste(fake_bin, Sys.getenv("PATH"),
                   sep = .Platform$path.sep)), suppressWarnings(
        withr::with_dir(source_dir, system2(
          make, "check-go-version", stdout = TRUE, stderr = TRUE))))
    expect_true((attr(rejected, "status") %||% 0L) != 0L)
    expect_match(paste(rejected, collapse = "\n"), "requires exactly")
  }
})
