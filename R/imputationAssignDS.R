#' Create one locally imputed analysis data frame
#' @param data_name Aligned source data.
#' @param columns Columns to impute when owned locally.
#' @param predictors Candidate predictor columns owned locally.
#' @param seed Reproducible imputation draw identifier.
#' @param allow_intercept_only Permit the local posterior predictive alternative.
#' @return A data frame for server-side assignment only.
#' @export
dsvertImputeDatasetDS <- function(data_name, columns, predictors,
    seed = 1L, allow_intercept_only = FALSE) {
  .validate_data_name(data_name)
  working <- get(data_name, envir = parent.frame())
  if (!is.data.frame(working)) stop("Imputation source is not a data frame", call. = FALSE)
  summaries <- list()
  for (j in seq_along(columns)) {
    column <- columns[[j]]
    if (!column %in% names(working)) next
    output <- "dsvert_imputed_value"
    if (output %in% names(working)) stop("Reserved imputation column already exists", call. = FALSE)
    summaries[[column]] <- dsvertImputeColumnDS("working", column, output,
      seed = as.integer(seed + j - 1L), allow_intercept_only = allow_intercept_only,
      predictor_columns = intersect(predictors, names(working)))
    working[[column]] <- working[[output]]
    working[[output]] <- NULL
  }
  attr(working, "dsvert_imputation") <- summaries
  working
}

#' Read guarded imputation counts and method names
#' @param data_name Assigned imputed data frame.
#' @return A list of local imputation summaries without row values.
#' @export
dsvertImputationInfoDS <- function(data_name) {
  .validate_data_name(data_name)
  data <- get(data_name, envir = parent.frame())
  summaries <- attr(data, "dsvert_imputation", exact = TRUE)
  if (is.null(summaries)) stop("Imputation metadata is unavailable", call. = FALSE)
  for (summary in summaries) {
    .dsvert_guard_min_agg_count(summary$n_observed, "observed imputation cohort")
    if (summary$n_imputed > 0L)
      .dsvert_guard_min_agg_count(summary$n_imputed, "missing imputation count")
  }
  summaries
}
