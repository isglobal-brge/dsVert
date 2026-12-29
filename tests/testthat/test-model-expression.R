# Model expressions sent by the analyst may only combine data columns with the allowed functions.
test_that("allowed model expressions still evaluate as in R", {
  d <- data.frame(x = c(1, 2, 3, 4), y = c(2, 3, 5, 7), g = c("a", "b", "a", "b"))
  expect_equal(dsVert:::.model_expression("log(x)", d), log(d$x))
  expect_equal(as.numeric(dsVert:::.model_expression("I(x^2) + y", d)), d$x^2 + d$y)
  expect_equal(dsVert:::.model_expression("ifelse(x > 2, 1, 0)", d), c(0, 0, 1, 1))
  expect_equal(dsVert:::.model_expression("factor(g)", d), factor(d$g))
  expect_equal(unname(dsVert:::.model_expression("poly(x, 2)", d)), unname(stats::poly(d$x, 2)), ignore_attr = TRUE)
})

test_that("a call whose function is not one plain allowed name is refused", {
  d <- data.frame(x = c(1, 2, 3, 4))
  for (text in c("log(1)(2)", "I(sum)(x)", "c(sum)(x)", "(function() 1)()", "sum(x)", "x$y", "get('x')", "y + 1"))
    expect_error(dsVert:::.model_expression(text, d), "Unsupported or unavailable model expression", info = text)
})
