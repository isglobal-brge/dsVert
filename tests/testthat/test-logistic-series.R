test_that("analytic logistic series bounds interpolation and factorization separately", {
  set.seed(443);x<-c(-1,1,runif(250,-1,1));y<-c(-2,2,runif(250,-2,2))
  for(kind in c("mean","information","softplus")) {
    s<-.model_logistic_series(c(1,2),kind,1e-10)
    value<-rep(0,length(x))
    for(k in seq_len(s$rank))value<-value+.model_series_value(x,s$a[,k])*.model_series_value(y/2,s$b[,k])
    mu<-plogis(x+y)
    expected<-switch(kind,mean=mu,information=mu*(1-mu),softplus=log1p(exp(x+y)))
    expect_lt(s$error,1e-10)
    expect_lte(max(abs(value-expected)),s$error+1e-13)
    expect_true(s$rank<=min(s$degree+1))
  }
  s<-.model_logistic_series(c(0,0),"mean")
  expect_equal(drop(s$a%*%t(s$b)),.5,tolerance=1e-14)
})
