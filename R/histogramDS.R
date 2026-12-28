#' @title Guarded histogram counts
#' @description Release counts only when every positive bin, tail and
#'   missingness count satisfies the custodian's nfilter.tab threshold.
#'
#' @param data_name Character. Name of the server-side data frame.
#' @param variable Character. Name of the numeric column to bucketise.
#' @param edges Numeric vector (length K+1, strictly increasing). Defines the
#'   K buckets \code{[edges[1], edges[2]), ..., [edges[K], edges[K+1]]}
#'   (the last bucket is right-closed).
#' @param suppress_small_cells,fail_on_small_cells Compatibility arguments.
#'   Custodian thresholds always apply and a small positive cell destroys the
#'   complete result, independently of these values.
#'
#' @return A list with elements
#'   \itemize{
#'     \item \code{counts}: length-K integer vector of per-bucket counts
#'     \item \code{below}: number of observations strictly below the
#'       lowest edge \code{edges[1]}
#'     \item \code{above}: number of observations strictly above the
#'       highest edge \code{edges[K+1]}
#'     \item \code{n_total}: number of non-missing observations
#'     \item \code{n_na}: number of missing observations
#'     \item \code{edges}: the edges vector (echoed for client-side reproducibility)
#'   }
#'
#' @seealso \code{getObsCountDS}
#' @keywords internal
dsvertHistogramDS <- function(
    data_name, variable, edges,
    suppress_small_cells = TRUE,
    fail_on_small_cells = TRUE) {
  # --- Validate inputs --------------------------------------------------
  if (!is.character(data_name) || length(data_name) != 1) {
    stop("data_name must be a single character string", call. = FALSE)
  }
  if (!is.character(variable) || length(variable) != 1) {
    stop("variable must be a single character string", call. = FALSE)
  }
  if (!is.numeric(edges) || length(edges) < 2) {
    stop("edges must be a numeric vector of length >= 2", call. = FALSE)
  }
  if (is.unsorted(edges, strictly = TRUE)) {
    stop("edges must be strictly increasing", call. = FALSE)
  }
  max_bins <- as.integer(getOption("dsvert.histogram_max_bins", 1000L))
  if (is.finite(max_bins) && (length(edges) - 1L) > max_bins) {
    stop("histogram requested ", length(edges) - 1L, " bins > ",
         "dsvert.histogram_max_bins (", max_bins, "); refusing (F9: limits ",
         "CDF/order-statistic reconstruction from fine analyst-chosen edges)",
         call. = FALSE)
  }

  .validate_data_name(data_name)
  data <- .aligned_data(data_name, parent.frame())

  if (!is.data.frame(data)) {
    stop("Object '", data_name, "' is not a data frame", call. = FALSE)
  }
  if (!variable %in% names(data)) {
    stop("Variable '", variable, "' not found in data frame '",
         data_name, "'", call. = FALSE)
  }

  raw <- data[[variable]]
  if (!is.numeric(raw)) {
    stop("Variable '", variable,
         "' must be numeric for histogram bucketing", call. = FALSE)
  }

  n_na <- sum(is.na(raw))
  x <- raw[!is.na(raw)]

  # --- Bucket assignment ------------------------------------------------
  K <- length(edges) - 1L
  # findInterval returns 0 for x < edges[1], K+1 for x > edges[K+1].
  # rightmost.closed = TRUE ensures x == edges[K+1] falls into bucket K.
  idx <- findInterval(x, edges, rightmost.closed = TRUE)
  counts <- as.integer(tabulate(idx, nbins = K))
  below <- sum(idx == 0L)
  above <- sum(idx > K)

  .dsvert_guard_min_agg_count(length(x), "histogram")
  .dsvert_guard_cluster_sizes(c(counts, below, above, n_na), "histogram count")

  list(
    counts = counts,
    below = below,
    above = above,
    n_total = length(x),
    n_na = n_na,
    edges = edges,
    small_cell_policy = "fail"
  )
}
