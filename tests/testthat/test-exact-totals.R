test_that("local totals accumulate products exactly before one rounding", {
  total<-function(...) .Call("dsvert_sum_products",list(...),PACKAGE="dsVert")
  expect_identical(total(c(1e16,1,-1e16)),c(1,0))
  expect_identical(total(c(1+2^-52,-1),c(1-2^-52,1)),c(-2^-104,0))
  expect_identical(total(c(1,2^-54)),c(1,2^-54))
  expect_identical(total(rep(1,10000)),c(10000,0))
  expect_error(total(c(Inf)),"Nonfinite")
})

test_that("Poisson constants carry directed function and summation bounds", {
  constants<-function(y,bits).Call("dsvert_poisson_constants",as.numeric(y),as.integer(bits),PACKAGE="dsVert")
  expect_identical(constants(rep(c(0,1),100),128),list(c(0,0),c(0,0)))
  low<-constants(0:200,64);high<-constants(0:200,256)
  for(j in 1:2) {
    expect_lte(abs(low[[j]][1]-high[[j]][1]),low[[j]][2]+high[[j]][2])
    expect_lte(high[[j]][2],low[[j]][2])
  }
  expect_equal(high[[1]][1],sum((1:200)*log(1:200)),tolerance=1e-14)
  expect_equal(high[[2]][1],sum(lgamma(1:201)),tolerance=1e-14)
  expect_error(constants(c(-1,2),128),"nonnegative integer")
})
