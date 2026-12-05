test_that("the final result boundary accepts only model summaries", {
  set.seed(20261205)
  d <- data.frame(x=rnorm(100), z=rnorm(100))
  d$y <- 1+.2*d$x+rnorm(100)
  models <- list(gaussian=lm(y~x+z,d),binomial=glm(I(y>1)~x+z,d,family=binomial()),
                 poisson=glm(round(abs(y))~x+z,d,family=poisson()))
  for (family in names(models)) {
    fit <- models[[family]]
    beta <- coef(fit); attr(beta,"patient_values") <- d$y
    out <- .dsvert_exact_result(family,names(beta),beta,vcov(fit),
      c(nobs=nrow(d),AIC=AIC(fit),deviance=deviance(fit)),TRUE,1)
    expect_named(out,c("schema","family","coefficients","std_errors","covariance","fit_statistics","convergence"))
    expect_equal(unname(out$coefficients),unname(coef(fit)))
    expect_null(attr(out$coefficients,"patient_values"))
    expect_false(any(c("residuals","fitted.values","gradient","hessian","trace","model","y","x") %in% names(out)))
    expect_error(.dsvert_exact_result(family,names(beta),beta,vcov(fit),c(score=2),TRUE,1),"Invalid")
  }
  for (family in c("negative_binomial","ordinal","multinomial","ridge","lasso","lmm","glmm","gee","cox")) {
    expect_equal(.dsvert_exact_result(family,c("a","b"),c(1,2),diag(2),c(nobs=100),TRUE,2)$family,family)
  }
  expect_error(.dsvert_exact_result("gaussian",c("a","a"),c(1,2),diag(2),c(nobs=100),TRUE,1),"Invalid")
  expect_error(.dsvert_exact_result("gaussian",c("a","b"),c(1,2),diag(c(1,-1)),c(nobs=100),TRUE,1),"Invalid")
  expect_error(.dsvert_exact_result("gaussian",c("a","b"),c(1,2),diag(2),c(nobs=100),TRUE,2^32),"Invalid")
  family <- "gaussian"; attr(family,"patient_values") <- 1:100
  converged <- TRUE; attr(converged,"patient_values") <- 1:100
  clean <- .dsvert_exact_result(family,c("a","b"),c(1,2),diag(2),c(nobs=100),converged,1)
  expect_null(attributes(clean$family))
  expect_null(attributes(clean$convergence$converged))
})
