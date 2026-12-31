test_that("local totals accumulate products exactly before one rounding", {
  total<-function(...) .Call("dsvert_sum_products",list(...),PACKAGE="dsVert")
  expect_identical(total(c(1e16,1,-1e16)),c(1,0))
  expect_identical(total(c(1+2^-52,-1),c(1-2^-52,1)),c(-2^-104,0))
  expect_identical(total(c(1,2^-54)),c(1,2^-54))
  expect_identical(total(rep(1,10000)),c(10000,0))
  expect_error(total(c(Inf)),"Nonfinite")
})
