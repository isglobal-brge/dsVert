# Guarded local block of a vertical correlation matrix.
localCorDS <- function(data_name, variables, session_id = NULL) {
  data <- .resolveData(data_name, parent.frame(), session_id)
  if (!is.character(variables) || !length(variables) || anyNA(variables) ||
      anyDuplicated(variables) || !all(variables %in% names(data)))
    stop("Correlation variables must name distinct local columns", call. = FALSE)
  X <- as.matrix(data[variables])
  if (!is.numeric(X) || anyNA(X) || any(!is.finite(X)))
    stop("Correlation requires complete finite numeric columns", call. = FALSE)
  .check_glm_disclosure(X, p_total = ncol(X))
  result <- stats::cor(X)
  if (any(!is.finite(result))) stop("Correlation is undefined for a constant column", call. = FALSE)
  list(correlation = result, n_obs = nrow(X))
}
