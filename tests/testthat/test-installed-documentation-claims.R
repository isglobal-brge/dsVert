test_that("installed release rules describe aggregate disclosure thresholds", {
  root <- normalizePath(testthat::test_path("..", ".."), mustWork = TRUE)
  path <- file.path(root, "inst", "docs", "release-rules.md")
  if (!file.exists(path)) path <- system.file("docs", "release-rules.md", package = "dsVert")
  text <- paste(readLines(path, warn = FALSE), collapse = "\n")
  expect_match(text, "nfilter.tab", fixed = TRUE)
  expect_match(text, "nfilter.glm", fixed = TRUE)
  expect_match(text, "nfilter.subset", fixed = TRUE)
})
