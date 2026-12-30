# Keep the removed release interfaces out of both source and installed text.
# Numeric character codes prevent the guard from matching its own pattern.
# Only the vocabulary of the removed privacy release stays banned; generic words
# of the computation core (noise bounds, error budgets, lattice samplers) and the
# mixed-case notation of a derivation (as in dP) are allowed.
test_that("retired release vocabulary remains absent", {
  root <- normalizePath(testthat::test_path("..", ".."), mustWork = TRUE)
  if (!file.exists(file.path(root, "DESCRIPTION"))) root <- system.file(package = "dsVert")
  pattern <- intToUtf8(c(40L,63L,60L,33L,91L,65L,45L,90L,97L,45L,122L,93L,41L,40L,63L,58L,100L,112L,124L,68L,80L,41L,40L,63L,33L,91L,65L,45L,90L,97L,45L,122L,93L,41L,124L,40L,63L,105L,58L,100L,105L,102L,102L,101L,114L,101L,110L,116L,105L,97L,108L,124L,115L,121L,110L,111L,112L,115L,105L,115L,124L,99L,97L,112L,115L,117L,108L,101L,124L,99L,114L,111L,115L,115L,91L,45L,95L,93L,103L,114L,105L,100L,124L,103L,114L,105L,100L,91L,45L,95L,93L,97L,114L,116L,105L,102L,97L,99L,116L,41L,124L,91L,97L,45L,122L,93L,68L,80L,91L,65L,45L,90L,95L,93L,124L,40L,94L,124L,47L,41L,100L,112L,91L,65L,45L,90L,93L))
  top <- list.files(root, full.names = TRUE, all.files = TRUE, no.. = TRUE)
  top <- top[!basename(top) %in% c(".git", ".Rproj.user")]
  files <- c(top, unlist(lapply(top[dir.exists(top)], list.files,
    recursive = TRUE, full.names = TRUE, all.files = TRUE, include.dirs = TRUE), use.names = FALSE))
  failures <- character()
  for (path in files) {
    relative <- substring(path, nchar(root) + 2L)
    if (grepl(pattern, relative, perl = TRUE)) failures <- c(failures, relative)
    if (dir.exists(path)) next
    size <- file.info(path)$size
    if (!is.finite(size)) next
    bytes <- readBin(path, "raw", n = size)
    if (any(bytes == as.raw(0L))) next
    contents <- tryCatch(rawToChar(bytes), error = function(e) "")
    if (!isTRUE(validUTF8(contents))) next
    if (identical(basename(path), "NEWS.md")) {
      history <- strsplit(contents, "<!-- historical-release-notes -->", fixed = TRUE)[[1L]]
      expect_length(history, 2L)
      if (length(history) == 2L)
        expect_identical(digest::digest(history[[2L]], algo = "sha256", serialize = FALSE),
          "e929aecefb3d6f943988400e7411f260d6b8f277fd770e21c40ccfe7ecd1e41b")
      contents <- history[[1L]]
    }
    if (grepl(pattern, contents, perl = TRUE)) failures <- c(failures, relative)
  }
  expect_identical(unique(failures), character())
})
