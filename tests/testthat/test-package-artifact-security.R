test_that("installed artifacts contain no serialized sessions or secret files", {
  source_inst <- file.path(.dsvert_test_source_roots(), "inst")
  source_inst <- source_inst[dir.exists(source_inst)]
  roots <- if (length(source_inst)) {
    source_inst[[1L]]
  } else {
    package_root <- .dsvert_test_package_file()
    file.path(package_root, c("bin", "docs", "dsvert-mpc"))
  }
  shipped <- unlist(lapply(roots, list.files,
    recursive = TRUE, full.names = TRUE, all.files = TRUE,
    include.dirs = FALSE), use.names = FALSE)
  forbidden <- shipped[grepl(
    paste0("\\.(rds|rda|rdata|rhistory|qs|fst|feather|parquet|",
           "sqlite|sqlite3|db|pem|key|p12|pfx)$"),
    shipped, ignore.case = TRUE)]

  expect_identical(forbidden, character())
})

test_that("runtime third-party notices enter the source package", {
  root <- .dsvert_test_package_file("inst", "dsvert-mpc")
  text <- paste(readLines(file.path(root, "THIRD_PARTY_NOTICES.md"), warn = FALSE),
                collapse = "\n")
  shipped <- list.files(file.path(root, "third_party"),
                        pattern = "\\.(LICENSE|NOTICE)$")
  cited <- unique(regmatches(text, gregexpr(
    "third_party/[A-Za-z0-9_.-]+\\.(LICENSE|NOTICE)", text))[[1L]])
  brace <- regmatches(text, regexec(
    "third_party/([A-Za-z0-9-]+)-\\{([A-Za-z0-9,-]+)\\}\\.LICENSE", text))[[1L]]
  if (length(brace)) cited <- c(cited, paste0("third_party/", brace[[2L]], "-",
    strsplit(brace[[3L]], ",", fixed = TRUE)[[1L]], ".LICENSE"))
  expect_gt(length(shipped), 0L)
  expect_setequal(sub("^third_party/", "", cited), shipped)
  expect_true(all(file.exists(file.path(root, cited))))
})

test_that("every module linked into the runtime has a notice", {
  go <- Sys.which("go")
  skip_if(!nzchar(go), "Go is required to list the runtime's modules")
  binary <- .findMpcBinary()
  info <- suppressWarnings(system2(go, c("version", "-m", shQuote(binary)),
                                   stdout = TRUE, stderr = TRUE))
  skip_if(!is.null(attr(info, "status")), "the runtime carries no module list")
  modules <- sub("^\\s*dep\\s+(\\S+)\\s.*$", "\\1",
                 grep("^\\s*dep\\s", info, value = TRUE))
  expect_gt(length(modules), 0L)
  root <- .dsvert_test_package_file("inst", "dsvert-mpc")
  text <- paste(readLines(file.path(root, "THIRD_PARTY_NOTICES.md"), warn = FALSE),
                collapse = "\n")
  missing <- modules[!vapply(modules, grepl, logical(1L), x = text, fixed = TRUE)]
  expect_identical(missing, character())
})

test_that("source build policy retains notices and Go sources and excludes compiled runtimes", {
  buildignore <- .dsvert_test_package_file(
    ".Rbuildignore", source_only = TRUE)
  root <- dirname(buildignore)
  patterns <- readLines(buildignore, warn = FALSE)
  patterns <- patterns[nzchar(patterns)]
  excluded <- function(path) any(vapply(
    patterns, grepl, logical(1L), x = path,
    ignore.case = TRUE, perl = TRUE))
  notices <- c(
    "inst/dsvert-mpc/THIRD_PARTY_NOTICES.md",
    file.path("inst", "dsvert-mpc", "third_party", list.files(
      file.path(root, "inst", "dsvert-mpc", "third_party"),
      pattern = "\\.LICENSE$", full.names = FALSE)))
  expect_false(any(vapply(notices, excluded, logical(1L))))
  expect_false(excluded("inst/dsvert-mpc/main.go"))
  expect_true(excluded("inst/bin"))
  expect_true(excluded("inst/dsvert-mpc/dsvert-mpc"))
})
