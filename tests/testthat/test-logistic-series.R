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

test_that("coefficient arithmetic can exceed binary64 SVD precision", {
  s<-.model_logistic_series(c(.5,.75),'mean',1e-18)
  expect_lte(s$error,1e-18)
  checked<-.model_logistic_series(c(.5,.75),'mean',1e-18,list(a=s$a,b=s$b))
  expect_equal(checked$error,s$error)
  expect_error(.model_logistic_series(c(.5,.75),'mean',1e-18,list(a=0*s$a,b=s$b)),
    'exceed the uniform error budget')
})

test_that("tight logistic factors stay compact without relaxing their certificate", {
  s<-.model_logistic_series(c(2,2),'mean',6.25e-14)
  expect_lte(s$error,6.25e-14)
  expect_lt(s$rank,min(s$degree+1L))
  checked<-.model_logistic_series(c(2,2),'mean',6.25e-14,list(a=s$a,b=s$b))
  expect_equal(checked$error,s$error)
})

test_that("numeric certificates are cached only for identical arguments", {
  cache<-new.env(parent=emptyenv())
  s<-.model_logistic_series(c(.5,.75),'mean',1e-10,cache=cache)
  expect_identical(.model_logistic_series(c(.5,.75),'mean',1e-10,cache=cache),s)
  factors<-list(a=s$a,b=s$b)
  expect_identical(.model_logistic_series(c(.5,.75),'mean',1e-10,factors,cache),s)
  factors$a[]<-0
  expect_error(.model_logistic_series(c(.5,.75),'mean',1e-10,factors,cache),
               'exceed the uniform error budget')
  tighter<-.model_logistic_series(c(.5,.75),'mean',1e-12,cache=cache)
  expect_lte(tighter$error,1e-12)
  wider<-.model_logistic_series(c(1,.75),'mean',1e-12,cache=cache)
  expect_gt(wider$degree[1],tighter$degree[1])
})
