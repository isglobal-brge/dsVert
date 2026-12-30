library(testthat)
library(survival)
source("tests/p5/glmm-reference.R")
source("tests/p5/cox-chain-reference.R")

test_that("score-only Breslow chain oracle matches coxph, then ties and strata", {
  set.seed(53081)
  n <- 60L
  D <- data.frame(x=rnorm(n),z=rnorm(n),time=runif(n,1,10),status=rbinom(n,1,.7),
    stratum=rep(1:2,length.out=n),w=rep(c(1,2),length.out=n),off=rnorm(n,sd=.1))
  for(scenario in c("untied","ties","strata")) {
    data <- D
    if(scenario!="untied")data$time <- ceiling(data$time)
    if(scenario!="strata")data$stratum <- 1L else
      data$stratum <- factor(data$stratum,levels=1:2,labels=c("first","second"))
    u <- p5_uploads(list(A=as.matrix(data["x"]),B=as.matrix(data["z"])))
    actual <- p5_cox_chain_fit(u,data$time,data$status,strata=data$stratum,
      weights=data$w,offset=data$off,tile=13L)
    ref <- coxph(Surv(time,status)~x+z+strata(stratum)+offset(off),data=data,
      weights=w,ties="breslow",control=coxph.control(eps=1e-12,toler.chol=1e-14,iter.max=100L))
    expect_lt(max(abs(actual$coefficients-coef(ref))),1e-8)
    expect_lt(max(abs(actual$se-sqrt(diag(vcov(ref))))),1e-8)
    expect_lt(abs(actual$loglik-ref$loglik[2])/max(1,abs(ref$loglik[2])),1e-8)
    expect_identical(actual$final$score_aggregation_engine_products,0L)
    expect_equal(actual$final$final_mean_engine_products,actual$final$events*2)
    expect_identical(actual$final$second_moment_entries,0L)
    expect_true(actual$simulated)
    expect_false(actual$production_release)
    expect_null(actual$certificate) # parity is not a protected-fit certificate
  }
})
