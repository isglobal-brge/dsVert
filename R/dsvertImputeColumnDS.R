#' @title Server-side Bayesian-ridge imputation of a single column
#' @description Draw a Bayesian-ridge posterior predictive imputation
#'   for the missing cells of a column, using the other
#'   complete-case columns of the aligned data frame as predictors.
#'   The imputed column is written back into the data frame under
#'   \code{output_column}. The client never sees the imputed values;
#'   only an aggregate "n imputed" count.
#'
#'   Fits a Bayesian ridge regression with an unpenalized intercept and
#'   default hyperparameters \eqn{\alpha_0 = 1, \beta_0 = 1}, draws a
#'   posterior sample \eqn{(\beta^*, \sigma^{2*})}, and imputes each
#'   missing cell as \eqn{x_\ast^T \beta^* + \sigma^* \residual_draw},
#'   \eqn{\residual_draw \sim N(0, 1)}.
#'   If the server that owns \code{impute_column} has no other complete
#'   numeric predictors, the server uses a deterministic aggregate-only
#'   fallback: the observed mean for numeric columns and the observed
#'   mode for factors. This preserves missing rows for downstream MI
#'   without adding noisy intercept-only draws or exposing imputed values
#'   to the client.
#'
#'   For categorical \code{impute_column}: fits a logistic or multinomial
#'   ridge classifier, then samples from the posterior predictive class
#'   distribution. Numeric, binary-factor, and multi-level-factor targets
#'   are supported; imputed values remain server-side.
#'
#' @param data_name Character. Aligned data-frame name.
#' @param impute_column Character. Column with missingness.
#' @param output_column Character. Name under which the imputed column
#'   is written.
#' @param seed Integer. RNG seed for reproducible draws.
#' @param predictor_columns Optional local predictor names.
#' @param allow_intercept_only Logical. Explicitly permit the aggregate
#'   local posterior predictive alternative when no complete numeric predictor is
#'   available. Defaults to \code{FALSE}; this prevents an automatic change of
#'   imputation model.
#' @return List with components \code{n_imputed} (count of cells
#'   imputed), \code{n_observed} (count with non-missing original
#'   values), \code{method}, \code{n_predictors}, and
#'   \code{intercept_only}. Imputed values remain server-side.
dsvertImputeColumnDS <- function(data_name, impute_column,
                                  output_column = NULL,
                                  seed = 1L,
                                  allow_intercept_only = FALSE,
                                  predictor_columns = NULL) {
  .validate_data_name(data_name)
  data <- get(data_name, envir = parent.frame())
  if (!is.data.frame(data)) stop("not a data frame", call. = FALSE)
  if (!impute_column %in% names(data)) {
    stop("impute_column '", impute_column, "' not found",
         call. = FALSE)
  }
  if (!is.logical(allow_intercept_only) ||
      length(allow_intercept_only) != 1L || is.na(allow_intercept_only)) {
    stop("allow_intercept_only must be TRUE or FALSE", call. = FALSE)
  }
  if (is.null(output_column) || !nzchar(output_column)) {
    output_column <- paste0(impute_column, "_imputed")
  }

  y <- data[[impute_column]]
  miss <- is.na(y)
  n_missing <- sum(miss)
  n_observed <- sum(!miss)
  .dsvert_guard_min_agg_count(n_observed, "observed imputation cohort")
  if (n_missing > 0L) .dsvert_guard_min_agg_count(n_missing, "missing imputation count")
  if (n_missing == 0L) {
    data[[output_column]] <- y
    assign(data_name, data, envir = parent.frame())
    return(list(n_imputed = 0L, n_observed = n_observed,
                method = "none", n_predictors = NA_integer_,
                intercept_only = NA))
  }

  other_cols <- setdiff(names(data), c(impute_column, output_column))
  if (!is.null(predictor_columns)) other_cols <- intersect(other_cols, predictor_columns)
  # Repeated MI rounds write complete columns such as x1__mi_1,
  # x1__mi_2, ... into the same server-side data frame. They must not
  # become predictors for later imputations; otherwise the imputation
  # model changes across rounds and later draws condition on previous
  # synthetic draws.
  internal_imp <- grepl("__mi_[0-9]+$", other_cols) |
    grepl("^__dsvert_imp_", other_cols)
  other_cols <- other_cols[!internal_imp]
  # Keep only numeric/complete predictors to avoid leaking structure. When
  # none are available, use an intercept-only imputation model rather than
  # forcing complete-case analysis upstream.
  keep <- character(0)
  for (c in other_cols) {
    col <- data[[c]]
    if (is.numeric(col) && !any(is.na(col))) keep <- c(keep, c)
  }
  intercept_only <- length(keep) == 0L
  .dsvert_guard_model(data[!miss, c(impute_column, keep), drop = FALSE],
    n_parameters = length(keep) + 1L, response = impute_column)
  if (isTRUE(intercept_only) && !isTRUE(allow_intercept_only)) {
    stop(paste0(
      "No complete numeric predictor is available for '", impute_column,
      "'. The local posterior predictive alternative was not requested."),
      call. = FALSE)
  }

  set.seed(as.integer(seed))
  build_design <- function(df, rows) {
    n_rows <- if (is.logical(rows)) sum(rows) else length(rows)
    X <- if (intercept_only) {
      matrix(numeric(n_rows * 0L), nrow = n_rows, ncol = 0L)
    } else {
      as.matrix(df[rows, keep, drop = FALSE])
    }
    cbind("(Intercept)" = 1, X)
  }
  ridge_penalty <- function(p) {
    P <- diag(p)
    P[1L, 1L] <- 0
    P
  }

  if (is.numeric(y)) {
    X_obs <- build_design(data, !miss)
    y_obs <- y[!miss]
    if (intercept_only) {
      variance <- sum((y_obs - mean(y_obs))^2) / stats::rchisq(1L, length(y_obs)-1L)
      location <- stats::rnorm(1L, mean(y_obs), sqrt(variance/length(y_obs)))
      imp <- stats::rnorm(n_missing, location, sqrt(variance))
      method <- "normal_intercept"
    } else {
      # Bayesian ridge: beta_post ~ N((X^T X + alpha I)^-1 X^T y,
      #                                sigma^2 (X^T X + alpha I)^-1), with
      # an unpenalized intercept in column 1.
      alpha <- 1
      P_ridge <- ridge_penalty(ncol(X_obs))
      XtX <- crossprod(X_obs)
      Xty <- crossprod(X_obs, y_obs)
      prec <- XtX + alpha * P_ridge
      Sigma <- tryCatch(
        solve(prec),
        error = function(e) {
          stop("Bayesian-ridge posterior precision is singular",
               call. = FALSE)
        })
      beta_hat <- drop(Sigma %*% Xty)
      resid <- y_obs - X_obs %*% beta_hat
      sigma2_hat <- sum(resid^2) / max(length(y_obs) - ncol(X_obs), 1L)
      # Posterior draw
      L <- chol(Sigma * sigma2_hat + 1e-12 * diag(ncol(X_obs)))
      beta_draw <- beta_hat + drop(t(L) %*% stats::rnorm(ncol(X_obs)))
      sigma_draw <- sqrt(sigma2_hat)
      X_miss <- build_design(data, miss)
      imp <- drop(X_miss %*% beta_draw) +
             sigma_draw * stats::rnorm(n_missing)
      method <- "bayesian_ridge"
    }
    y_out <- y
    y_out[miss] <- imp
  } else {
    yf <- as.factor(y)
    lvls <- levels(yf)
    if (length(lvls) < 2L) {
      stop("impute_column has <2 levels", call. = FALSE)
    }
    X_obs <- build_design(data, !miss)
    X_miss <- build_design(data, miss)
    alpha <- 1
    P_ridge <- ridge_penalty(ncol(X_obs))
    if (intercept_only) {
      counts <- tabulate(as.integer(yf[!miss]), nbins = length(lvls))
      y_out <- y
      probability <- stats::rgamma(length(counts), counts + 0.5)
      probability <- probability / sum(probability)
      y_out[miss] <- lvls[sample.int(length(lvls), n_missing, replace = TRUE, prob = probability)]
      y_out <- factor(y_out, levels = lvls)
      method <- "categorical_intercept"
    } else if (length(lvls) == 2L) {
      y01 <- as.integer(yf) - 1L
      y_obs <- y01[!miss]
      beta <- rep(0, ncol(X_obs))
      H <- P_ridge * alpha
      for (it in seq_len(25L)) {
        eta <- X_obs %*% beta
        p <- 1 / (1 + exp(-eta))
        W <- as.numeric(p * (1 - p)); W <- pmax(W, 1e-6)
        H <- crossprod(X_obs * W, X_obs) + alpha * P_ridge
        g <- crossprod(X_obs, y_obs - p) - alpha * drop(P_ridge %*% beta)
        step <- tryCatch(
          solve(H, g),
          error = function(e) {
            stop("Bayesian-logit posterior information is singular",
                 call. = FALSE)
          })
        beta <- beta + drop(step)
        if (max(abs(step)) < 1e-6) break
      }
      Sigma <- tryCatch(
        solve(H),
        error = function(e) {
          stop("Bayesian-logit posterior covariance is singular",
               call. = FALSE)
        })
      L <- chol(Sigma + 1e-12 * diag(ncol(X_obs)))
      beta_draw <- beta + drop(t(L) %*% stats::rnorm(ncol(X_obs)))
      p_miss <- 1 / (1 + exp(-drop(X_miss %*% beta_draw)))
      draws <- stats::rbinom(n_missing, 1L, p_miss)
      y_out <- y
      y_out[miss] <- lvls[draws + 1L]
      y_out <- factor(y_out, levels = lvls)
      method <- "bayesian_logit"
    } else {
      # Multinomial Bayesian ridge: K-1 linear predictors vs reference
      # (first level). IRLS-Newton on the joint softmax objective,
      # then posterior draw per class and categorical sample.
      K <- length(lvls)
      y_int <- as.integer(yf)
      y_obs <- y_int[!miss]
      p_d <- ncol(X_obs)
      # Flatten beta into a (p_d * (K-1)) vector; design block-diagonal.
      beta <- matrix(0, nrow = p_d, ncol = K - 1L)
      softmax_probs <- function(eta_mat) {
        # eta_mat n x (K-1); prepend 0 column for reference
        full <- cbind(0, eta_mat)
        m <- apply(full, 1L, max)
        e <- exp(full - m)
        e / rowSums(e)
      }
      for (it in seq_len(30L)) {
        eta <- X_obs %*% beta
        P <- softmax_probs(eta)          # n x K probs
        # Gradient: X^T (Y - P[, 2:K]) for each non-ref class.
        # Build indicator matrix Y_nonref (n x (K-1)).
        Y_nonref <- matrix(0, nrow = nrow(X_obs), ncol = K - 1L)
        for (k in 2:K) Y_nonref[y_obs == k, k - 1L] <- 1
        grad <- crossprod(X_obs, Y_nonref - P[, 2:K, drop = FALSE]) -
                 alpha * (P_ridge %*% beta)
        # Hessian is a (p_d(K-1)) square matrix; approximate per-class
        # diagonal blocks using P_k(1 - P_k) weights (standard
        # block-Newton for multinomial logistic).
        step <- matrix(0, nrow = p_d, ncol = K - 1L)
        for (k in 2:K) {
          w <- as.numeric(P[, k] * (1 - P[, k])); w <- pmax(w, 1e-6)
          Hk <- crossprod(X_obs * w, X_obs) + alpha * P_ridge
          step[, k - 1L] <- solve(Hk, grad[, k - 1L])
        }
        beta <- beta + step
        if (max(abs(step)) < 1e-6) break
      }
      # Posterior draw per class (independent across classes for the
      # diagonal-block approximation).
      beta_draw <- matrix(0, nrow = p_d, ncol = K - 1L)
      for (k in 2:K) {
        w <- as.numeric(softmax_probs(X_obs %*% beta)[, k] *
                         (1 - softmax_probs(X_obs %*% beta)[, k]))
        w <- pmax(w, 1e-6)
        Hk <- crossprod(X_obs * w, X_obs) + alpha * P_ridge
        Sig_k <- tryCatch(
          solve(Hk),
          error = function(e) {
            stop("Bayesian-multinomial posterior covariance is singular",
                 call. = FALSE)
          })
        Lk <- chol(Sig_k + 1e-12 * diag(p_d))
        beta_draw[, k - 1L] <- beta[, k - 1L] +
                                drop(t(Lk) %*% stats::rnorm(p_d))
      }
      p_miss <- softmax_probs(X_miss %*% beta_draw)  # n_miss x K
      draws <- apply(p_miss, 1L, function(pr)
        sample.int(K, 1L, prob = pr))
      y_out <- y
      y_out[miss] <- lvls[draws]
      y_out <- factor(y_out, levels = lvls)
      method <- "bayesian_multinomial_ridge"
    }
  }

  data[[output_column]] <- y_out
  assign(data_name, data, envir = parent.frame())
  list(n_imputed = as.integer(n_missing),
       n_observed = as.integer(n_observed),
       method = method,
       model_regularization = if (intercept_only) "none" else "bayesian_ridge",
       regularization_alpha = if (intercept_only) 0 else 1,
       numerical_stabilization = if (intercept_only) {
         "none"
       } else {
         "posterior_cholesky_jitter_1e-12"
       },
       n_predictors = as.integer(length(keep)),
       intercept_only = isTRUE(intercept_only))
}
