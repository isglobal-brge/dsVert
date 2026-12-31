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

test_that('shifted Clenshaw keeps the existing factor error allowance', {
  set.seed(28274)
  for(span in c(.5,3,7,2^300,2^-300))for(shift in c(0,span/4)) {
    normalized<-c(-.5,0,.5,runif(40,-.5,.5))
    input<-normalized*span-shift
    for(co in list(c(0),c(1,1),c(-1,0,1),rnorm(80)*exp(-(0:79)/10))) {
      # Form exact dyadic shifted cases where possible. Rmpfr supplies the
      # independent 256-bit normalization and recurrence for non-dyadic spans.
      skip_if_not_installed('Rmpfr')
      x<-(Rmpfr::mpfr(input,256)+Rmpfr::mpfr(shift,256))/Rmpfr::mpfr(span,256)
      a<-b<-Rmpfr::mpfr(rep(0,length(input)),256)
      if(length(co)>1L)for(j in seq.int(length(co),2L)){next_value<-2*x*a-b+co[j];b<-a;a<-next_value}
      reference<-x*a-b+co[1]
      actual<-.Call('dsvert_series_shifted_values',input,shift,span,co,PACKAGE='dsVert')
      error<-as.numeric(abs(Rmpfr::mpfr(actual,256)-reference))
      expect_true(all(error<=.model_series3_error(co,8*2^-127)))
    }
  }
  expect_error(.Call('dsvert_series_shifted_values',1,1,1,c(1,1),PACKAGE='dsVert'),'outside its interval')
})
