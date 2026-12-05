test_that("every registered remote method has the namespace refusal guard", {
  registered <- .dsvert_registered_remote_methods(system.file("DESCRIPTION",package="dsVert"))
  expect_gt(length(registered), 0L)
  for (name in registered) {
    value <- get(name, asNamespace("dsVert"))
    expect_true(is.function(value), info = name)
    expect_identical(attr(value, "dsvert.guarded.entrypoint"), name)
  }
})
