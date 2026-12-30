library(testthat)
source("tests/p5/glmm-reference.R")

test_that("step 23 simulated totals and conditional modes match pooled R", {
  set.seed(5301)
  n <- 180L; group <- rep(1:6, each = 30L)
  x <- cbind(1, rnorm(n), rnorm(n)); beta <- c(.1, -.2, .15)
  offsets <- rnorm(n, sd = .1); weights <- rep(c(1, 2), length.out = n)
  errors <- list()
  for (family in list(poisson(), binomial())) {
    eta <- drop(x %*% beta) + offsets
    mu <- family$linkinv(eta + rep(seq(-.4, .4, length.out = 6), each = 30))
    y <- if (family$family == "poisson") rpois(n, mu) else rbinom(n, 1, mu)
    for (owners in 2:3) for (reverse in c(FALSE, TRUE)) {
      parts <- list(A = x[, 1:2, drop = FALSE], B = x[, 3, drop = FALSE])
      betas <- list(A = beta[1:2], B = beta[3])
      if (owners == 3L) { parts$C <- matrix(numeric(), n, 0); betas$C <- numeric() }
      if (reverse) { parts <- rev(parts); betas <- rev(betas) }
      uploads <- p5_uploads(parts)
      fit <- p5_glmm_modes(uploads, betas, y, group, matrix(2),
                          offset = offsets, weights = weights, family = family, tile = 17L)
      score <- function(b, rows) sum(weights[rows] * (y[rows] - family$linkinv(eta[rows] + b))) - 2*b
      ref <- vapply(split(seq_len(n), group), function(r)
        uniroot(score, c(-10, 10), rows = r, tol = 1e-14)$root, numeric(1))
      default <- vapply(split(seq_len(n), group), function(r)
        uniroot(score, c(-10, 10), rows = r)$root, numeric(1))
      expect_lt(max(abs(fit$modes[, 1] - ref)), 1e-8)
      expected_ll <- 0
      for (g in 1:6) {
        r <- which(group == g); m <- family$linkinv(eta[r] + ref[g])
        expect_equal(fit$totals[[g]]$y, sum(weights[r] * y[r]))
        expect_equal(fit$totals[[g]]$mean, sum(weights[r] * m), tolerance = 1e-10)
        expect_equal(fit$totals[[g]]$weight, sum(weights[r] * family$variance(m)), tolerance = 1e-10)
        logp <- if (family$family == "poisson") dpois(y[r], m, log = TRUE) else dbinom(y[r], 1, m, log = TRUE)
        expected_ll <- expected_ll + sum(weights[r] * logp) - ref[g]^2 -
          log(2 + sum(weights[r] * family$variance(m))) / 2 + log(2) / 2
      }
      expect_lt(abs(fit$laplace - expected_ll), 1e-8 * max(1, abs(expected_ll)))
      expect_true(fit$simulated); expect_false(fit$production_release)
      errors[[length(errors) + 1L]] <- data.frame(family = family$family, owners = owners,
        reversed = reverse, tight = max(abs(fit$modes[, 1] - ref)),
        default = max(abs(fit$modes[, 1] - default)), likelihood = abs(fit$laplace - expected_ll))
      uploads$close(); expect_error(uploads$read(1L), "Unavailable")
    }
  }
  print(do.call(rbind, errors), row.names = FALSE)
})

test_that("random-slope moment blocks use the same uploaded columns", {
  set.seed(5322); n <- 120L; group <- rep(1:4, each = 30)
  x <- cbind(1, rnorm(n)); z <- cbind(1, rnorm(n)); beta <- c(.1, -.15)
  eta <- drop(x %*% beta); y <- rpois(n, exp(eta))
  precision <- matrix(c(3, .2, .2, 4), 2)
  for (owners in 2:3) {
    parts <- list(A = x[, 1, drop = FALSE], B = x[, 2, drop = FALSE])
    betas <- list(A = beta[1], B = beta[2])
    if (owners == 3L) { parts$C <- matrix(numeric(), n, 0); betas$C <- numeric() }
    uploads <- p5_uploads(parts)
    fit <- p5_glmm_modes(uploads, betas, y, group, precision, z = z)
    for (g in 1:4) {
      r <- which(group == g); zz <- z[r, , drop = FALSE]
      # Independent pooled Newton oracle uses row-level vectors, not totals.
      b <- c(0, 0)
      for (i in 1:20) {
        m <- exp(eta[r] + drop(zz %*% b))
        b <- b + solve(crossprod(zz, zz*m) + precision,
                       crossprod(zz, y[r]-m) - precision %*% b)
      }
      expect_equal(fit$modes[g, ], drop(b), tolerance = 1e-10)
    }
    expect_error(p5_glmm_modes(uploads, betas, y, group, precision, z = z, steps = 1), "converge")
    expect_error(p5_glmm_modes(uploads, betas, y, group, precision, z = z,
                              revision = "different"), "revision")
  }
})

test_that("simulated admission and source lifetime are explicit", {
  u <- p5_uploads(list(A = matrix(1, 12, 1), B = matrix(numeric(), 12, 0)))
  args <- list(uploads = u, beta = list(A = 0, B = numeric()), y = rep(1, 12),
               group = c(rep(1, 11), 2), precision = matrix(1))
  expect_error(do.call(p5_glmm_modes, args), "threshold")
  expect_error(u$read(13L), "rows")
  u$close(); expect_error(u$read(1L), "Unavailable")
})
