# Read dsBase's options at each admission, including changes in live workers.
.dsvert_disclosure_settings <- function() {
  defaults <- c(nfilter.glm = 0.33, nfilter.tab = 3, nfilter.subset = 3)
  value <- lapply(names(defaults), function(name) {
    x <- getOption(name, getOption(paste0("default.", name), defaults[[name]]))
    # DataSHIELD profiles can supply numeric settings as strings, as in
    # dsBase's listDisclosureSettingsDS/as.numeric callers.
    if ((!is.numeric(x) && !is.character(x)) || length(x) != 1L) {
      stop("Invalid disclosure setting: ", name, call. = FALSE)
    }
    x <- suppressWarnings(as.numeric(x))
    if (!is.finite(x) ||
        (name == "nfilter.glm" && (x <= 0 || x >= 1)) ||
        (name == "nfilter.tab" && (x < 0 || x != floor(x))) ||
        (name == "nfilter.subset" && (x < 1 || x != floor(x)))) {
      stop("Invalid server disclosure setting: ", name, call. = FALSE)
    }
    as.numeric(x)
  })
  stats::setNames(value, names(defaults))
}

.dsvert_guard_subset <- function(n, settings = .dsvert_disclosure_settings()) {
  if (!is.numeric(n) || length(n) != 1L || !is.finite(n) ||
      n < 0 || n != floor(n)) stop("Invalid model sample size", call. = FALSE)
  if (n < settings$nfilter.subset) {
    stop("FAILED: disclosure risk, as the length of the subset to be created is less than nfilter.subset",
         call. = FALSE)
  }
  invisible(TRUE)
}

.dsvert_guard_matrix_release <- function(n_obs, p, what = "model") {
  settings <- .dsvert_disclosure_settings()
  .dsvert_guard_subset(n_obs, settings)
  if (!is.numeric(p) || length(p) != 1L || !is.finite(p) ||
      p < 1 || p != floor(p)) stop("Invalid model parameter count", call. = FALSE)
  if (p > settings$nfilter.glm * n_obs) {
    stop("ERROR: Model has too many parameters, there is a possible risk of disclosure - please simplify model",
         call. = FALSE)
  }
  invisible(settings)
}

# Called locally after applying the common inclusion mask, before sharing.
# n_parameters must be derived from the complete peer-authenticated expanded
# design. It must not be an analyst assertion or this owner's column count.
.dsvert_guard_model <- function(data, n_parameters, response = NULL,
                                keep = rep(TRUE, nrow(data))) {
  if (!is.data.frame(data) || !is.logical(keep) || length(keep) != nrow(data) ||
      anyNA(keep) || (!is.null(response) &&
        (!is.character(response) || anyNA(response) ||
         !all(response %in% names(data))))) {
    stop("Invalid local model admission", call. = FALSE)
  }
  settings <- .dsvert_guard_matrix_release(sum(keep), n_parameters)
  for (name in names(data)) {
    x <- data[[name]][keep]
    if (anyNA(x)) stop("Incomplete model data; align complete cases before fitting", call. = FALSE)
    categorical <- is.factor(x) || is.character(x) || is.logical(x)
    if (is.numeric(x) && any(!is.finite(x))) stop("Non-finite model data", call. = FALSE)
    if (categorical || length(unique(x)) == 2L) {
      counts <- table(x)
      if (any(counts > 0 & counts < settings$nfilter.tab)) {
        label <- if (name %in% response) "y vector" else "at least one column in X matrix"
        stop("ERROR: ", label,
             " has a category less than filter threshold for table cell size",
             call. = FALSE)
      }
    }
  }
  invisible(TRUE)
}

.dsvert_cluster_min_size <- function() {
  settings <- .dsvert_disclosure_settings()
  max(settings$nfilter.subset, settings$nfilter.tab)
}
.dsvert_guard_cluster_sizes <- function(sizes, what = "per-cluster aggregate") {
  if (!is.numeric(sizes) || !length(sizes) || any(!is.finite(sizes)) ||
      any(sizes < 0 | sizes != floor(sizes))) stop("Invalid cluster sizes", call. = FALSE)
  for (n in sizes[sizes > 0]) .dsvert_guard_min_agg_count(n, what)
  invisible(.dsvert_cluster_min_size())
}
.dsvert_guard_min_agg_count <- function(count, what = "share-sum aggregate") {
  .dsvert_guard_subset(count)
  if (count < .dsvert_cluster_min_size())
    stop("Aggregate contains fewer than nfilter.tab observations", call. = FALSE)
  invisible(.dsvert_cluster_min_size())
}

.dsvert_guard_share_aggregate <- function(value, ring = "ring63") {
  raw <- tryCatch(jsonlite::base64_dec(.base64url_to_base64(value)),
    error = function(e) stop("Invalid aggregate share", call. = FALSE))
  width <- if (identical(ring, "ring127")) 16L else 8L
  if (length(raw) %% width) stop("Invalid aggregate share width", call. = FALSE)
  .dsvert_guard_min_agg_count(length(raw) / width)
}
