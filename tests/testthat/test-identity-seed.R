test_that("startup requires an externally provisioned signing identity", {
  root <- withr::local_tempdir()
  path <- file.path(root, "identity.seed")
  withr::local_options(list(dsvert.state_dir = root,
    dsvert.identity_seed_path = path, dsvert.identity_seed = NULL,
    default.dsvert.identity_seed = NULL))
  expect_error(.get_identity_seed(), "[Pp]rovision")
  expect_false(file.exists(path))
  expect_error(.dsvert_initialize_service_state(), "[Pp]rovision")
  expect_false(file.exists(path))
})

test_that("existing signing material is read without creating additional state", {
  root <- withr::local_tempdir()
  path <- file.path(root, "identity.seed")
  encoded <- jsonlite::base64_enc(as.raw(rep(1L, 32L)))
  writeLines(encoded, path)
  Sys.chmod(path, "0600")
  withr::local_options(list(dsvert.state_dir = root,
    dsvert.identity_seed_path = path, dsvert.identity_seed = NULL,
    default.dsvert.identity_seed = NULL))
  before <- readBin(path, "raw", n = 100L)
  expect_identical(.get_identity_seed(), encoded)
  expect_silent(.dsvert_initialize_service_state())
  expect_identical(readBin(path, "raw", n = 100L), before)
  expect_identical(list.files(root, all.files = FALSE), "identity.seed")
})

test_that("signing key reader rejects malformed and linked files", {
  root <- withr::local_tempdir()
  path <- file.path(root, "identity.seed")
  writeLines("invalid", path)
  Sys.chmod(path, "0600")
  expect_error(.dsvert_validate_identity_seed_file(path), "256")
  writeLines(jsonlite::base64_enc(as.raw(rep(1L, 32L))), path)
  Sys.chmod(path, "0644")
  expect_error(.dsvert_validate_identity_seed_file(path), "owner-only")
  Sys.chmod(path, "0600")
  link <- file.path(root, "link")
  if (file.symlink(path, link)) expect_error(.dsvert_validate_identity_seed_file(link), "symbolic link")
})

test_that("first startup removes historical state without making replacements", {
  root <- withr::local_tempdir()
  retired <- file.path(root, "privacy")
  dir.create(retired)
  writeLines("old", file.path(retired, "state"))
  withr::local_options(list(dsvert.state_dir = root, dsvert.identity_seed_path = file.path(root, "identity.seed")))
  expect_silent(.dsvert_remove_retired_state())
  expect_false(dir.exists(retired))
  expect_length(list.files(root, all.files = FALSE), 0L)
  expect_silent(.dsvert_remove_retired_state())
  expect_length(list.files(root, all.files = FALSE), 0L)
})
