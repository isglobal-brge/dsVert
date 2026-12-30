library(testthat)
source("tests/p5/glmm-reference.R")
source("tests/p5/guard-reference.R")

test_that("Gaussian S reuses the fitted uploads on every owner order", {
  set.seed(5303); n <- 180L; x <- cbind(1, rnorm(n), rnorm(n))
  weights <- rep(c(0, 1, 2), length.out = n); y <- rnorm(n)
  for (owners in 2:3) for (reverse in c(FALSE, TRUE)) {
    parts <- list(A = x[, 1:2, drop = FALSE], B = x[, 3, drop = FALSE])
    if (owners == 3L) parts$C <- matrix(numeric(), n, 0)
    if (reverse) parts <- rev(parts)
    u <- p5_uploads(parts)
    design <- do.call(cbind, u$read(seq_len(n)))
    info <- crossprod(design, design * weights)
    before <- u$count()
    guard <- p5_guard_total(u, solve(info), weights = weights, tile = 11L)
    pooled <- lm(y ~ design - 1, weights = weights)
    expect_equal(guard$S, sum(hatvalues(pooled)^2), tolerance = 1e-12)
    expect_equal(u$count() - before, ceiling(n/11))
    expect_identical(guard$upload_revision, u$revision)
    expect_lte(guard$maximum_tile_rows, 11L)
    expect_false(guard$released)
    expect_false(any(c("pass", "guard_bit", "safe") %in% names(guard)))
    expect_error(p5_guard_total(u, solve(info), revision = "new-source"), "revision")
    # Mutating the caller's source cannot change the uploads used by the fit.
    parts[[1]][] <- 100
    expect_equal(p5_guard_total(u, solve(info), weights = weights)$S, guard$S, tolerance = 1e-12)
    other <- p5_uploads(list(A = x[, 1:2, drop = FALSE], B = x[, 3, drop = FALSE]),
                         revision = "analyst-2")
    u$close(); expect_error(p5_guard_total(u, solve(info)), "Unavailable")
    expect_silent(other$read(1L)); other$close()
  }
})

test_that("tau fixtures distinguish sufficient S, fallback and high leverage without releasing bits", {
  tau <- .5
  designs <- list(
    sufficient = matrix(1, 100, 1),
    fallback = cbind(1, rep(c(-1, 1), 5)),
    high = cbind(1, c(rep(0, 19), 1)))
  for (owners in 2:3) for (name in names(designs)) {
    x <- designs[[name]]; n <- nrow(x)
    parts <- list(A = x, B = matrix(numeric(), n, 0))
    if (owners == 3) parts$C <- matrix(numeric(), n, 0)
    u <- p5_uploads(parts); inv <- solve(crossprod(x))
    guard <- p5_guard_total(u, inv, tile = 3L)
    h <- rowSums((x %*% inv) * x)
    expect_equal(guard$S, sum(h^2), tolerance = 1e-12)
    expect_lte(max(h), sqrt(guard$S) + 1e-14)
    if (name == "sufficient") expect_lt(guard$S, tau^2)
    if (name == "fallback") { expect_gt(guard$S, tau^2); expect_lt(max(h), tau) }
    if (name == "high") expect_gt(max(h), tau)
    expect_false(guard$released)
  }
})

test_that("singular fits use the independent estimable columns as R does", {
  set.seed(5388); n <- 80; v <- rnorm(n); x <- cbind(1, v, v)
  q <- qr(x); active <- q$pivot[seq_len(q$rank)]
  ref <- lm(rnorm(n) ~ x - 1)
  expect_true(is.na(coef(ref)[3]))
  design <- x[, active, drop = FALSE]
  u <- p5_uploads(list(A = design[, 1, drop = FALSE], B = design[, 2, drop = FALSE]))
  guard <- p5_guard_total(u, solve(crossprod(design)))
  expect_equal(guard$S, sum(hatvalues(ref)^2), tolerance = 1e-12)
})

test_that("reference fixtures are excluded from production call graphs", {
  production <- c(list.files("R", full.names = TRUE),
                  "NAMESPACE", "DESCRIPTION", "inst/dsvert-mpc/main.go",
                  "inst/dsvert-mpc/session_worker.go")
  text <- unlist(lapply(production, readLines, warn = FALSE))
  expect_false(any(grepl("p5_glmm|p5_cox_first|p5_guard_total|tests/p5", text)))
})
