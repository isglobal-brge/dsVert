#' @title Guarded two-way contingency table
#' @description Release counts and margins only after all positive cells
#'   satisfy the custodian's disclosure threshold.
#'
#' @param data_name Character. Name of the server-side data frame.
#' @param var1 Character. First variable (rows of the contingency table).
#' @param var2 Character. Second variable (columns).
#' @param suppress_small_cells,fail_on_small_cells Compatibility arguments.
#'   Custodian thresholds always apply and a small positive cell destroys the
#'   complete result, independently of these values.
#'
#' @return A list with elements:
#'   \itemize{
#'     \item \code{counts}: integer matrix with rows indexed by
#'       \code{row_levels} and columns by \code{col_levels}
#'     \item \code{row_levels}: character vector (factor levels of var1)
#'     \item \code{col_levels}: character vector (factor levels of var2)
#'     \item \code{row_margins}: integer vector of row sums
#'     \item \code{col_margins}: integer vector of column sums
#'     \item \code{n}: total number of complete-case observations
#'     \item \code{n_na}: number of rows with missingness in either variable
#'   }
#' @seealso \code{dsvertHistogramDS}
dsvertContingencyDS <- function(
    data_name, var1, var2,
    suppress_small_cells = TRUE,
    fail_on_small_cells = TRUE) {
  if (!is.character(data_name) || length(data_name) != 1) {
    stop("data_name must be a single character string", call. = FALSE)
  }
  if (!is.character(var1) || length(var1) != 1 ||
      !is.character(var2) || length(var2) != 1) {
    stop("var1 and var2 must be single character strings", call. = FALSE)
  }
  if (var1 == var2) {
    stop("var1 and var2 must differ", call. = FALSE)
  }

  .validate_data_name(data_name)
  data <- .aligned_data(data_name, parent.frame())
  if (!is.data.frame(data)) {
    stop("Object '", data_name, "' is not a data frame", call. = FALSE)
  }
  for (v in c(var1, var2)) {
    if (!v %in% names(data)) {
      stop("Variable '", v, "' not found in data frame '",
           data_name, "'", call. = FALSE)
    }
  }

  x <- data[[var1]]
  y <- data[[var2]]

  keep <- !is.na(x) & !is.na(y)
  n_na <- sum(!keep)
  x <- x[keep]
  y <- y[keep]
  n <- length(x)

  fx <- as.factor(x)
  fy <- as.factor(y)
  tbl <- table(fx, fy)
  counts <- unname(as.matrix(tbl))
  mode(counts) <- "integer"
  row_levels <- levels(fx)
  col_levels <- levels(fy)
  row_margins <- as.integer(rowSums(counts))
  col_margins <- as.integer(colSums(counts))

  .dsvert_guard_min_agg_count(n, "contingency table")
  .dsvert_guard_cluster_sizes(c(as.numeric(counts), row_margins, col_margins, n_na),
    "contingency count")

  list(
    counts = counts,
    row_levels = row_levels,
    col_levels = col_levels,
    row_margins = row_margins,
    col_margins = col_margins,
    n = n,
    n_na = n_na,
    small_cell_policy = "fail"
  )
}
