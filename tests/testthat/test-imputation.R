test_that("numeric intercept imputation draws both parameters and missing observations", {
  D <- data.frame(x = c(1, 2, 3, 4, 5, 6, NA, NA, NA))

  res <- .model_impute_column("D", "x", "x_imp", seed = 11L,
                              allow_intercept_only = TRUE)

  expect_equal(res$n_imputed, 3L)
  expect_equal(res$method, "normal_intercept")
  expect_false(anyNA(D$x_imp))
  expect_equal(D$x_imp[!is.na(D$x)], D$x[!is.na(D$x)])
  expect_gt(stats::var(D$x_imp[is.na(D$x)]), 0)
})

test_that("aggregate-only imputation requires explicit opt-in", {
  D <- data.frame(x = c(1, 2, 3, 4, 5, 6, NA, NA, NA))

  expect_error(
    .model_impute_column("D", "x", "x_imp", seed = 11L),
    "alternative was not requested")
})

test_that("numeric imputation includes an unpenalized intercept", {
  D <- data.frame(
    x = c(10, 11, 12, NA, NA, NA, 15, 16, 17, 18),
    z = rep(0, 10))

  res <- .model_impute_column("D", "x", "x_imp", seed = 23L)

  expect_equal(res$n_imputed, 3L)
  expect_equal(res$method, "bayesian_ridge")
  expect_false(anyNA(D$x_imp))
  expect_gt(mean(D$x_imp[is.na(D$x)]), 8)
})

test_that("categorical intercept imputation retains the declared domain", {
  D <- data.frame(x = factor(c("a", "b", "b", "a", "b", "a", NA, NA, NA)))

  res <- .model_impute_column("D", "x", "x_imp", seed = 33L,
                              allow_intercept_only = TRUE)

  expect_equal(res$n_imputed, 3L)
  expect_equal(res$method, "categorical_intercept")
  expect_false(anyNA(D$x_imp))
  expect_equal(levels(D$x_imp), c("a", "b"))
  expect_true(all(as.character(D$x_imp[is.na(D$x)]) %in% c("a", "b")))
})

 test_that("imputation refuses a small missing group", {
  D <- data.frame(x = c(1:10, NA_real_))
  expect_error(.model_impute_column("D", "x", "x_imp", allow_intercept_only = TRUE),
    "nfilter")
  expect_false("x_imp" %in% names(D))
})


test_that("the imputation endpoint respects the non-permissive level", {
  withr::local_options(list(datashield.privacyControlLevel="non-permissive"))
  expect_error(vertImputedDS("D",""),"does not allow creating imputed data")
})
