#' Create one locally imputed analysis data frame
#' @param data_name Aligned source data.
#' @param columns Columns to impute when owned locally.
#' @param predictors Candidate predictor columns owned locally.
#' @param seed Reproducible imputation draw identifier.
#' @param allow_intercept_only Permit the local posterior predictive alternative.
#' @return A data frame for server-side assignment only.
#' @keywords internal
.model_impute <- function(data_name, columns, predictors,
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
    summaries[[column]] <- .model_impute_column("working", column, output,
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
#' @keywords internal
.model_impute_info <- function(data_name) {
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

#' Create a locally imputed aligned table
#' @param data Aligned source table name.
#' @param value Encoded imputation specification.
#' @return An aligned data frame for server-side assignment only.
#' @export
vertImputedDS <- function(data, value) {
  if(identical(getOption("datashield.privacyControlLevel","banana"),"non-permissive"))
    stop("This server's privacy control level does not allow creating imputed data",call.=FALSE)
  request<-.vert_decode(value)
  columns<-unlist(request$columns,use.names=FALSE);predictors<-unlist(request$predictors,use.names=FALSE)
  if(!is.character(columns)||!length(columns)||anyNA(columns)||anyDuplicated(columns)||
     !is.character(predictors)||anyNA(predictors)||length(request$seed)!=1L||
     !is.numeric(request$seed)||!is.finite(request$seed)||request$seed<0||
     request$seed!=floor(request$seed)||request$seed+length(columns)>.Machine$integer.max)
    stop("Invalid imputation specification",call.=FALSE)
  working<-.aligned_data(data,parent.frame())
  if(is.null(attr(working,"dsvert.alignment",exact=TRUE)))stop("Align the imputation source first",call.=FALSE)
  .dsvert_guard_subset(nrow(working))
  .model_impute("working",columns,predictors,as.integer(request$seed),request$allow_intercept_only)
}
