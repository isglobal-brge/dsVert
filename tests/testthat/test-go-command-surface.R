test_that("installed runtime advertises the matching federation API", {
  manifest <- .callMpcTool("runtime-capabilities", list())
  expect_identical(manifest$api_version, .DSVERT_MPC_API_VERSION)
  expect_true(is.list(manifest$capabilities))
  expect_true(isTRUE(manifest$capabilities$alignment$available))
  expect_setequal(unlist(manifest$capabilities$alignment$commands),
                  c("service-key", "trust", "federation", "alignment"))
  expect_false(isTRUE(manifest$capabilities$exact_gc$available))
})
