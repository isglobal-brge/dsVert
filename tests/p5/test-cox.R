library(testthat)
library(survival)
source("tests/p5/glmm-reference.R")
source("tests/p5/cox-reference.R")

test_that("eligible beta-zero passes match coxph with ties, strata and delayed entry", {
  set.seed(5302); n <- 180L
  D <- data.frame(x = rnorm(n), z = rnorm(n), time = sample(2:14, n, TRUE),
                  status = rbinom(n, 1, .6), stratum = rep(1:3, length.out = n),
                  offset = rnorm(n, sd = .1), w = rep(c(1, 2), length.out = n))
  D$start <- pmax(0, D$time - sample(1:10, n, TRUE))
  for (delayed in c(FALSE, TRUE)) {
    D$entry <- if (delayed) D$start else 0
    ref <- coxph(Surv(entry, time, status) ~ x + z + strata(stratum) + offset(offset),
                 data = D, weights = w, ties = "breslow", init = c(0, 0),
                 control = coxph.control(iter.max = 0, eps = 1e-12, toler.chol = 1e-14), x = TRUE, y = TRUE)
    for (owners in 2:3) for (outcome in LETTERS[seq_len(owners)]) {
      parts <- list(A = as.matrix(D["x"]), B = as.matrix(D["z"]))
      if (owners == 3L) parts$C <- matrix(numeric(), n, 0)
      parts <- parts[c(outcome, setdiff(names(parts), outcome))]
      beta <- lapply(parts, function(x) rep(0, ncol(x)))
      u <- p5_uploads(parts)
      actual <- p5_cox_first(u, D$time, D$status, outcome, beta, start = D$entry,
        strata = D$stratum, weights = D$w, offset = D$offset, tile = 13L)
      order <- unlist(lapply(parts, colnames), use.names = FALSE)
      expected_i <- solve(ref$var)[match(order, c("x", "z")), match(order, c("x", "z"))]
      expect_equal(unname(actual$information), unname(expected_i), tolerance = 1e-10)
      # Sum of row score residuals is the score at the supplied coefficients.
      expected_u <- colSums(residuals(ref, type = "score", weighted = TRUE))[order]
      expect_equal(unname(actual$score), unname(expected_u), tolerance = 1e-10)
      expect_lt(abs(actual$loglik - ref$loglik[1]), 1e-8 * max(1, abs(ref$loglik[1])))
      expect_identical(actual$reciprocal_count, 0L)
      expect_lte(actual$maximum_tile_rows, 13L)
      expect_false(actual$production_release)
      expect_error(p5_cox_first(u, D$time, D$status, outcome, beta,
                                offset_owner = setdiff(names(parts), outcome)[1]), "eligible")
      expect_error(p5_cox_first(u, D$time, D$status, outcome, beta,
                                weight_owner = setdiff(names(parts), outcome)[1]), "eligible")
      changed <- beta; changed[[which(lengths(beta) > 0)[1]]][1] <- .1
      expect_error(p5_cox_first(u, D$time, D$status, outcome, changed), "eligible")
    }
  }
})

test_that("a Cox first pass needs neither invertible design nor a fixed event cap", {
  n <- 90L; x <- cbind(x = seq_len(n)/n, alias = seq_len(n)/n)
  for (owners in 2:3) {
    parts <- list(A = x[, 1, drop = FALSE], B = x[, 2, drop = FALSE])
    if (owners == 3L) parts$C <- matrix(numeric(), n, 0)
    u <- p5_uploads(parts); beta <- lapply(parts, function(x) rep(0, ncol(x)))
    first <- p5_cox_first(u, seq_len(n), rep(1L, n), "A", beta, tile = 7L)
    expect_equal(unname(first$score[1]), unname(first$score[2]))
    expect_equal(first$information[, 1], first$information[, 2])
    expect_identical(first$events, n)
    expect_equal(first$loglik, -lgamma(n + 1), tolerance = 1e-12)
    expect_error(p5_cox_first(u, seq_len(n), rep(1L, n), "A", beta,
                              revision = "stale"), "revision")
  }
})
