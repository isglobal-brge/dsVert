
test_that("worker loss never silently recreates resident state", {
  storage <- new.env(parent = emptyenv())
  testthat::local_mocked_bindings(.session_storage = function() storage)
  on.exit(.dsvert_mpc_worker_stop(storage), add = TRUE)
  # The trusted list is resident worker state, as federations and models are.
  expect_identical(.callMpcTool("trust", list(values = list()))$keys, list())
  expect_true(storage$.runtime_worker$resident_seen)
  storage$.runtime_worker$process$kill()
  storage$.runtime_worker$process$wait(timeout = 1000)
  expect_error(.callMpcTool("trust", list(values = list())), "share state was lost")
  expect_true(storage$.runtime_failed)
  expect_null(storage$.runtime_worker)
  expect_error(.callMpcTool("trust", list(values = list())), "fresh DataSHIELD login")
})
