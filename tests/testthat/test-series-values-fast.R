test_that('enclosed extended Clenshaw agrees with the MPFR fallback budget', {
  set.seed(28273)
  x<-c(-1,-1+.Machine$double.eps,0,1-.Machine$double.eps,1,runif(200,-1,1))
  coefficients<-c(list(c(0),c(1,1),c(-1,0,1)),lapply(c(16,80,300,512),function(n)rnorm(n)*exp(-(0:(n-1))/15)))
  for(co in coefficients)for(scale in c(1,2^300,2^-300)) {
    co<-co*scale
    reference<-.Call('dsvert_series_values',x,co,PACKAGE='dsVert')
    actual<-.Call('dsvert_series_values_fast',x,co,PACKAGE='dsVert')
    bound<-2*.Machine$double.eps*abs(reference)+.model_series3_error(co,0,amplitude=0)
    expect_true(all(abs(actual-reference)<=bound))
  }
  # Zero at the endpoint forces the certified path to use its MPFR fallback.
  expect_identical(.Call('dsvert_series_values_fast',-1,c(1,1),PACKAGE='dsVert'),0)
  expect_error(.Call('dsvert_series_values_fast',2,c(1,1),PACKAGE='dsVert'),'outside its interval')
})
