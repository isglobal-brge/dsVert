test_that("histograms release complete admissible tables including missingness", {
  D <- data.frame(x = c(rep(c(-2, -.5, .5, 2), each = 10L), rep(NA_real_, 3L)))
  edges <- c(-3,-1,0,1,3)
  res <- dsvertHistogramDS("D", "x", edges)
  expect_equal(res$counts, rep(10L,4L))
  expect_equal(res$n_na, 3L)
  expect_equal(res$n_total, 40L)
  expect_equal(res$below + res$above, 0L)
})

test_that("a small cell or missingness count refuses the whole histogram", {
  D <- data.frame(x = c(rep(0,20L), 2))
  for (suppress in c(TRUE,FALSE)) for (fail in c(TRUE,FALSE))
    expect_error(dsvertHistogramDS("D", "x", c(-1,1,3),
      suppress_small_cells = suppress, fail_on_small_cells = fail), "nfilter")
  D <- data.frame(x = c(rep(0,20L), NA))
  expect_error(dsvertHistogramDS("D", "x", c(-1,1)), "nfilter")
  D <- data.frame(x = c(rep(0,20L), 4))
  expect_error(dsvertHistogramDS("D", "x", c(-1,1)), "nfilter")
})

test_that("histogram validates its variables and intervals", {
  D <- data.frame(x = seq_len(30), g = letters[rep(1:3,each=10)])
  expect_error(dsvertHistogramDS("D","x",1), "length >= 2")
  expect_error(dsvertHistogramDS("D","x",c(3,1,2)), "strictly increasing")
  expect_error(dsvertHistogramDS("D","absent",c(0,1)), "not found")
  expect_error(dsvertHistogramDS("D","g",c(0,1)), "numeric")
})

test_that("local moments match R and never release exact extrema", {
  D <- data.frame(x = c(seq_len(30), rep(NA_real_,3)))
  res <- dsvertLocalMomentsDS("D", "x")
  expect_equal(res$mean, mean(D$x,na.rm=TRUE))
  expect_equal(res$sd, sd(D$x,na.rm=TRUE))
  expect_true(is.na(res$min)); expect_true(is.na(res$max))
  expect_false(res$extrema_released)
  expect_equal(res$n_total,30L); expect_equal(res$n_na,3L)
  expect_error(dsvertLocalMomentsDS("D","x",return_extrema=TRUE), "Exact extrema")
  D <- data.frame(x = c(1,2))
  expect_error(dsvertLocalMomentsDS("D","x"), "nfilter")
  D <- data.frame(x = c(seq_len(30),NA_real_))
  expect_error(dsvertLocalMomentsDS("D","x"), "nfilter")
})
