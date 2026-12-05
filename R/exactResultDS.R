# The sole shape allowed at the future exact-fit publication boundary. This
# helper is internal: it does not fit a model or authorize an MPC opening.
# Callers supply names and dimension from the authenticated model plan.
.dsvert_exact_result <- function(family, coefficient_names, coefficients,
                                 covariance, fit_statistics, converged,
                                 iterations) {
  families <- c("gaussian", "binomial", "poisson", "negative_binomial",
    "ordinal", "multinomial", "ridge", "lasso", "lmm", "glmm", "gee", "cox")
  fail <- function() stop("Invalid final model result", call. = FALSE)
  if (!is.character(family) || length(family) != 1L || !family %in% families ||
      !is.character(coefficient_names) || !length(coefficient_names) ||
      anyNA(coefficient_names) || any(!nzchar(coefficient_names)) ||
      anyDuplicated(coefficient_names)) fail()
  p <- length(coefficient_names)
  if (!is.numeric(coefficients) || length(coefficients) != p ||
      any(!is.finite(coefficients)) || !is.matrix(covariance) ||
      !is.numeric(covariance) || !identical(dim(covariance),c(p,p)) ||
      any(!is.finite(covariance)) || any(diag(covariance) < 0) ||
      !isTRUE(all.equal(unname(covariance),unname(t(covariance)),
                       tolerance=1e-10,check.attributes=FALSE))) fail()
  allowed_statistics <- c("nobs", "df.residual", "deviance", "logLik", "AIC", "dispersion")
  if (!is.numeric(fit_statistics) || is.null(names(fit_statistics)) ||
      anyDuplicated(names(fit_statistics)) || any(!names(fit_statistics) %in% allowed_statistics) ||
      any(!is.finite(fit_statistics)) || !is.logical(converged) ||
      length(converged) != 1L || is.na(converged) ||
      !is.numeric(iterations) || length(iterations) != 1L ||
      !is.finite(iterations) || iterations < 0 ||
      iterations > .Machine$integer.max || iterations != floor(iterations)) fail()
  # Rebuild bare vectors/matrices. Do not copy model objects or their
  # attributes: glm, coxph and mixed-model objects contain patient-level data.
  coefficient_names <- as.character(coefficient_names)
  beta <- stats::setNames(as.numeric(coefficients), coefficient_names)
  covariance <- matrix(as.numeric(covariance),p,p,
                       dimnames=list(coefficient_names,coefficient_names))
  list(schema="dsvert-exact-result-v1",family=as.character(family),
       coefficients=beta,std_errors=stats::setNames(sqrt(diag(covariance)),coefficient_names),
       covariance=covariance,
       fit_statistics=stats::setNames(as.numeric(fit_statistics),as.character(names(fit_statistics))),
       convergence=list(converged=as.logical(converged),iterations=as.integer(iterations)))
}
