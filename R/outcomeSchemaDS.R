
#' @title List the public schema levels of an outcome column
#' @description Aggregate. Returns only a public categorical domain: declared
#'   factor levels or a custodian-configured domain. It never derives or returns
#'   observed counts or data-dependent unique values.
#' @param data_name Character. Name of the data frame symbol on the server.
#' @param y_var Character. Name of the outcome column on the label server.
dsvertOutcomeLevelsDS <- function(data_name, y_var) {
  .validate_data_name(data_name)
  data <- get(data_name, envir = parent.frame())
  if (!is.data.frame(data)) stop("not a data frame", call. = FALSE)
  if (!y_var %in% names(data)) stop("y_var not found", call. = FALSE)
  y <- data[[y_var]]
  if (is.factor(y)) {
    lv <- levels(y)
    source <- "factor_schema"
  } else {
    domains <- getOption("dsvert.categorical_levels", list())
    if (!is.list(domains) || is.null(domains[[y_var]])) {
      stop("Outcome levels are not declared in the factor schema or the ",
           "custodian-owned dsvert.categorical_levels option; pass levels= ",
           "explicitly to the client method", call. = FALSE)
    }
    lv <- as.character(domains[[y_var]])
    source <- "custodian_schema"
  }
  if (length(lv) < 2L || anyNA(lv) || any(!nzchar(lv)) || anyDuplicated(lv)) {
    stop("Outcome categorical domain is invalid", call. = FALSE)
  }
  list(levels = lv, source = source)
}
