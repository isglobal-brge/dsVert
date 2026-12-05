# Tests for the .k2_enforce_K guards on LMM K=2 entry points
# (worker2-lmm-k2-guards-2026-04-28). The LMM closed-form GLS
# driver requires exactly K=2 servers (ds.vertLMM.closed_form.R:17,
# 53), so each LMM DS function below is a K=2-specific entry point
# and must refuse cross-K calls per the same defense-in-depth pattern
# applied to ord_joint / mnl_joint / NB / Cox K=2 / GLM K=2 in
# Q4(B+) commit dsVert 566c938.
#
# Pattern: stub a fresh session via .S(), set
# ss$peer_transport_pks to a list of length 2 (= K=3) or 1 (= K=2),
# call the function, expect stop on K mismatch.

library(testthat)

.mk_session <- function(K) {
  sid <- paste0("test-lmm-k2enforceK-", K, "-",
                  format(Sys.time(), "%H%M%OS3"),
                  "-", sample.int(1e6, 1L))
  ss <- dsVert:::.S(sid)
  if (K >= 2L) {
    ss$peer_transport_pks <- as.list(seq_len(K - 1L))
  }
  list(sid = sid, ss = ss)
}

# --- ClusterBroadcast family ---





test_that("stored LMM X covariance avoids client-supplied cluster vector", {
  withr::local_options(nfilter.subset = 3L)
  s <- .mk_session(2L)
  D <- data.frame(
    x = c(1, 2, 3, 4, 5, 6, 7, 8, 9, 10),
    z = c(2, 1, 3, 5, 4, 7, 6, 8, 10, 9))
  cid <- rep(1:2, each = 5L)
  s$ss$dsvert_cluster_ids <- cid
  stored <- dsVert:::dsvertLMMXCovarianceWithinStoredDS(
    data_name = "D", x_vars = c("x", "z"), session_id = s$sid)
  expected <- Reduce(`+`, lapply(split(seq_len(nrow(D)), cid), function(ix) {
    crossprod(scale(as.matrix(D[ix, c("x", "z")]),
                    center = TRUE, scale = FALSE))
  }))
  expect_equal(stored$SX2_within, expected)
  expect_equal(stored$df_within, nrow(D) - length(unique(cid)))
})


# --- ExactDS family ---



# --- GLSTransform family ---

# --- GramDS family ---
test_that("dsvertLMMLocalGramDS rejects K=3 session", {
  s <- .mk_session(3L)
  expect_error(
    dsVert:::dsvertLMMLocalGramDS(
      data_name = "fake", columns = "x",
      lambda_per_cluster = c(0.5, 0.5),
      session_id = s$sid),
    "K mismatch.*expected K=2.*got K=3")
})

test_that("dsvertLMMReceiveGramSharesDS rejects K=3 session", {
  s <- .mk_session(3L)
  expect_error(
    dsVert:::dsvertLMMReceiveGramSharesDS(session_id = s$sid),
    "K mismatch.*expected K=2.*got K=3")
})

test_that("dsvertLMMGramR1DS rejects K=3 session", {
  s <- .mk_session(3L)
  expect_error(
    dsVert:::dsvertLMMGramR1DS(
      peer_pk = "pk", x_col = "x", y_col = "y",
      session_id = s$sid),
    "K mismatch.*expected K=2.*got K=3")
})

test_that("dsvertLMMGramR2DS rejects K=3 session", {
  s <- .mk_session(3L)
  expect_error(
    dsVert:::dsvertLMMGramR2DS(
      is_party0 = TRUE, x_col = "x", y_col = "y",
      session_id = s$sid),
    "K mismatch.*expected K=2.*got K=3")
})

# --- Negative control: K=2 session does NOT trigger K-guard ---

test_that("dsvertLMMGramR1DS does NOT fire K-guard when K=2", {
  s <- .mk_session(2L)
  err <- tryCatch(
    dsVert:::dsvertLMMGramR1DS(
      peer_pk = "pk", x_col = "x", y_col = "y",
      session_id = s$sid),
    error = function(e) conditionMessage(e))
  expect_false(grepl("K mismatch", err))
})
