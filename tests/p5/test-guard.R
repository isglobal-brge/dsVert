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

test_that("draft-2 handful fixtures distinguish sufficient S, top-k fallback and refusal", {
  tau <- .5
  k <- 5L
  designs <- list(
    sufficient = matrix(1, 100, 1),
    fallback = cbind(1, rep(c(-1, 1), 20)),
    high = cbind(1, c(rep(0, 19), 1)))
  for (owners in 2:3) for (name in names(designs)) {
    x <- designs[[name]]; n <- nrow(x)
    parts <- list(A = x, B = matrix(numeric(), n, 0))
    if (owners == 3) parts$C <- matrix(numeric(), n, 0)
    u <- p5_uploads(parts); inv <- solve(crossprod(x))
    guard <- p5_guard_total(u, inv, tile = 3L)
    h <- rowSums((x %*% inv) * x)
    expect_equal(guard$S, sum(h^2), tolerance = 1e-12)
    largest <- sum(head(sort(h,decreasing=TRUE),k-1L))
    expect_lte(largest, sqrt((k-1)*guard$S) + 1e-14)
    expected <- switch(name,sufficient="sufficient",fallback="fallback-pass",high="refuse")
    expect_identical(p5_guard_reference_decision(guard$S,h,k,tau),expected)
    expect_false(guard$released)
  }
})

test_that("M stays in the contraction and fourth totals are reused", {
  set.seed(5341);n <- 120L;x <- cbind(1,rnorm(n),rnorm(n));w <- runif(n,.5,2)
  for(owners in 2:3) {
    parts <- list(A=x[,1:2,drop=FALSE],B=x[,3,drop=FALSE])
    if(owners==3L)parts$C <- matrix(numeric(),n,0)
    u <- p5_uploads(parts)
    fourth <- p5_fourth_totals(u,w,tile=7L)
    reads <- u$count();m <- solve(crossprod(x,x*w))
    actual <- p5_guard_contract(fourth,m)
    expect_length(fourth$totals,choose(ncol(x)+3,4))
    expect_equal(actual$S,sum((w*rowSums((x%*%m)*x))^2),tolerance=1e-12)
    expect_equal(p5_guard_contract(fourth,2*m)$S,4*actual$S,tolerance=1e-12)
    expect_identical(u$count(),reads)
    expect_false(actual$released)
  }
  h <- rep(1/8,16)
  expect_identical(p5_guard_reference_decision(sum(h^2),h),"refuse")
  expect_identical(p5_guard_reference_decision(.01,rep(.01,100),rho=1),"sufficient")
  expect_identical(p5_guard_reference_decision(.01,rep(.01,100),rho=3),"fallback-pass")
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
