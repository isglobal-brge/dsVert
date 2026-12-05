test_that("an undersized terminal risk set refuses the complete exact pass", {
  D <- data.frame(time = seq_len(12L), status = c(rep(0L, 3L), rep(1L, 9L)))
  sid <- paste0("risksets-", sample.int(1e8, 1L))
  ss <- .S(sid); ss$peer_transport_pks <- list("peer")
  ss$prior_output <- "private"; ss$.hidden <- "private"
  on.exit(.cleanup_session(sid), add = TRUE)
  expect_error(dsvertCoxEventTimeShareMaskDS("D", "time", "status",
    mask_output_key = "mask", y_output_key = "response", target_pk = "peer",
    session_id = sid), "nfilter")
  expect_null(.S(sid)$prior_output)
  expect_null(.S(sid)$.hidden)
})

test_that("rare event categories are refused before risk-mask construction", {
  D <- data.frame(time = seq_len(12L), status = c(1L, rep(0L, 11L)))
  sid <- paste0("risksets-", sample.int(1e8, 1L))
  ss <- .S(sid); ss$peer_transport_pks <- list("peer")
  on.exit(.cleanup_session(sid), add = TRUE)
  expect_error(dsvertCoxDiscreteShareMaskDS("D", "time", "status", J = 2L,
    bin_breaks = c(0, 6, 12), mask_output_key = "mask", y_output_key = "response",
    target_pk = "peer", session_id = sid), "y vector")
  expect_null(.S(sid)$mask)
  expect_null(.S(sid)$response)
})

test_that("person-period expansion does not inflate rare-category counts", {
  D <- data.frame(x = c(1, rep(0, 11)))
  sid <- paste0("cox-expansion-", sample.int(1e8,1L))
  ss <- .S(sid); ss$.hidden <- "private"
  on.exit(.cleanup_session(sid),add=TRUE)
  expect_error(dsvertCoxDiscreteExpandXDS("D","expanded",x_vars="x",J=20L,
    session_id=sid),"filter threshold")
  expect_false(exists("expanded",inherits=FALSE))
  expect_null(.S(sid)$.hidden)
})
