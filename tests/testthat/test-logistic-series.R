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

test_that("complementary log-log series bound their interpolation, the observed information included", {
  set.seed(444);x<-c(-1,1,runif(200,-1,1));y<-c(-1,1,runif(200,-1,1))
  for(kind in c("cmean","cinformation","csoftplus","cobserved")) {
    s<-.model_logistic_series(c(1,2),kind,1e-10)
    value<-rep(0,length(x))
    for(k in seq_len(s$rank))value<-value+.model_series_value(x,s$a[,k])*.model_series_value(y,s$b[,k])
    u<-exp(x+2*y);E<-expm1(u)
    expected<-switch(kind,cmean=u/E,cinformation=u^2/E,csoftplus=-log(-expm1(-u)),cobserved=u*((u-1)*exp(u)+1)/E^2)
    expect_lt(s$error,1e-10)
    expect_lte(max(abs(value-expected)),s$error+1e-13)
  }
})

test_that("complementary log-log slopes in t are certified by directed MPFR intervals", {
  slope<-function(kind,target,limit=4000000L)
    .Call("dsvert_cloglog_slope",as.integer(kind),20000L,as.double(target),as.integer(limit),PACKAGE="dsVert")
  # Kind 0: u/expm1(u), at most 1/2 (supremum 0.4125, the largest event-row
  # observed information); kind 1: u^2/expm1(u), at most 0.63 (0.6235); kind
  # 2: the observed information u((u-1)e^u+1)/expm1(u)^2, at most 0.43 (0.4261).
  for(case in list(c(0,.5),c(1,.63),c(2,.43))) {
    z<-slope(case[1],case[2])
    expect_identical(z[2],1);expect_lte(z[1],case[2]);expect_gte(z[3],20000)
  }
  # Without refinement the review's 20,000 cells already give 0.63.
  expect_lt(slope(1,Inf)[1],.63)
  # Targets below each supremum cannot be certified.
  for(case in list(c(0,.41),c(1,.62),c(2,.42)))expect_identical(slope(case[1],case[2],100000L)[2],0)
})
