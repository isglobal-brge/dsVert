test_that("local coordinates preserve the binary64 design exactly", {
  set.seed(87)
  for(x in list(50+10*rnorm(500),200+40*rnorm(500),3+2*rnorm(500),
      c(-1e100,1e-100,1e100),rep(170,200),c(0,2^-1074,1))) {
    z<-.model_coordinates(x)
    expect_identical(z$value*z$scale+z$center,x)
    expect_true(log2(z$scale)==round(log2(z$scale)))
  }
  expect_identical(.model_coordinates(c(40,50,60),FALSE)$center,0)
})
