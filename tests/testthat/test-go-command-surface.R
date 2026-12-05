test_that("runtime advertises the matching exact arithmetic API", {
  manifest <- .callMpcTool("runtime-capabilities", list())
  expect_identical(manifest$api_version, "2.0.0")
  expect_true(is.list(manifest$capabilities))
  expect_true("exact_gc" %in% names(manifest$capabilities))
})
