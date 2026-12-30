# Test-only plaintext oracle for MPC draft 1, step 23. Nothing in this
# directory is sourced by R/, native dispatch, or registered methods.
# This simulates the proposed per-group release; it does not authorize it.
p5_uploads <- function(parts, revision = "fixture-1") {
  stopifnot(length(parts) >= 2L, !is.null(names(parts)),
            !anyDuplicated(names(parts)), nzchar(revision))
  n <- unique(vapply(parts, nrow, integer(1)))
  stopifnot(length(n) == 1L, n > 0L,
            all(vapply(parts, function(x) is.matrix(x) && all(is.finite(x)), logical(1))))
  # Capture copies, including owners with zero selected columns. Revision and
  # row order refer to the admitted cohort in these fixtures, not admission.
  frozen <- unserialize(serialize(parts, NULL))
  closed <- FALSE
  reads <- 0L
  list(n = n, owners = names(parts), revision = revision,
       read = function(rows, current = revision) {
         if (closed || !identical(current, revision)) stop("Unavailable upload revision")
         if (anyNA(rows) || any(rows != as.integer(rows)) || any(rows < 1L | rows > n))
           stop("Invalid upload rows")
         reads <<- reads + 1L
         lapply(frozen, function(x) x[rows, , drop = FALSE])
       },
       count = function() reads,
       close = function() { frozen <<- NULL; closed <<- TRUE; invisible(NULL) })
}

p5_glmm_totals <- function(uploads, beta, y, group, modes, precision,
                           z = matrix(1, uploads$n, 1L), offset = rep(0, uploads$n),
                           weights = rep(1, uploads$n), family = poisson(),
                           nfilter = 5L, tile = 64L, revision = uploads$revision) {
  n <- uploads$n
  group <- droplevels(factor(group))
  q <- ncol(z)
  ng <- nlevels(group)
  stopifnot(length(y) == n, length(group) == n, length(offset) == n,
            length(weights) == n, nrow(z) == n, all(is.finite(z)),
            all(is.finite(y)), all(is.finite(weights)), all(weights > 0),
            all(is.finite(offset)), all(is.finite(modes)),
            identical(dim(modes), c(ng, q)), identical(dim(precision), c(q, q)),
            all(is.finite(precision)), isSymmetric(precision),
            all(eigen(precision, symmetric = TRUE, only.values = TRUE)$values > 0),
            tile >= 1L, nfilter >= 1L)
  if (any(tabulate(group, ng) < nfilter)) stop("Group below simulated admission threshold")
  if (!family$family %in% c("poisson", "binomial") ||
      !family$link %in% c("log", "logit")) stop("Reference link not specified")
  if (any(y < 0 | y != floor(y)) || (family$family == "binomial" && any(y > 1)))
    stop("Reference requires count or binary responses")
  totals <- lapply(seq_len(ng), function(g) list(y = 0, mean = 0, weight = 0,
    score = rep(0, q), information = matrix(0, q, q), loglik = 0))
  for (start in seq.int(1L, n, by = as.integer(tile))) {
    rows <- seq.int(start, min(n, start + tile - 1L))
    parts <- uploads$read(rows, revision)
    if (!identical(names(beta), names(parts))) stop("Coefficient owner mismatch")
    eta <- offset[rows]
    for (owner in names(parts)) {
      if (ncol(parts[[owner]]) != length(beta[[owner]])) stop("Coefficient shape mismatch")
      eta <- eta + drop(parts[[owner]] %*% beta[[owner]])
    }
    eta <- eta + rowSums(z[rows, , drop = FALSE] * modes[as.integer(group[rows]), , drop = FALSE])
    mu <- family$linkinv(eta)
    variance <- family$variance(mu)
    if (any(!is.finite(mu)) || any(!is.finite(variance)) || any(variance <= 0))
      stop("Reference numerical range exhausted")
    ll <- if (family$family == "poisson") dpois(y[rows], mu, log = TRUE) else
      dbinom(y[rows], 1, mu, log = TRUE)
    for (g in unique(as.integer(group[rows]))) {
      at <- which(as.integer(group[rows]) == g)
      r <- rows[at]; zz <- z[r, , drop = FALSE]; ww <- weights[r]
      t <- totals[[g]]
      t$y <- t$y + sum(ww * y[r]); t$mean <- t$mean + sum(ww * mu[at])
      t$weight <- t$weight + sum(ww * variance[at])
      t$score <- t$score + drop(crossprod(zz, ww * (y[r] - mu[at])))
      t$information <- t$information + crossprod(zz, zz * (ww * variance[at]))
      t$loglik <- t$loglik + sum(ww * ll[at])
      totals[[g]] <- t
    }
  }
  for (g in seq_len(ng)) {
    totals[[g]]$score <- totals[[g]]$score - drop(precision %*% modes[g, ])
    totals[[g]]$information <- totals[[g]]$information + precision
    totals[[g]]$loglik <- totals[[g]]$loglik -
      drop(crossprod(modes[g, ], precision %*% modes[g, ])) / 2
  }
  structure(totals, class = "p5_simulated_group_release")
}

p5_glmm_modes <- function(uploads, beta, y, group, precision,
                          z = matrix(1, uploads$n, 1L), ..., steps = 80L,
                          tolerance = 1e-12) {
  modes <- matrix(0, nlevels(droplevels(factor(group))), ncol(z))
  objective <- function(m) p5_glmm_totals(uploads, beta, y, group, m, precision, z, ...)
  current <- objective(modes)
  for (iteration in seq_len(steps)) {
    change <- vapply(current, function(t) solve(t$information, t$score), numeric(ncol(z)))
    # vapply simplifies a one-dimensional block to a vector.
    change <- if (ncol(z) == 1L) matrix(change, ncol = 1L) else t(change)
    if (max(abs(change)) < tolerance) break
    old <- sum(vapply(current, `[[`, numeric(1), "loglik"))
    damping <- 1
    repeat {
      candidate <- modes + damping * change
      trial <- objective(candidate)
      value <- sum(vapply(trial, `[[`, numeric(1), "loglik"))
      if (value >= old - 1e-12 * max(1, abs(old))) break
      damping <- damping / 2
      if (damping < 2^-30) stop("Reference mode search exhausted")
    }
    modes <- candidate; current <- trial
  }
  correction <- max(vapply(current, function(t) max(abs(solve(t$information, t$score))), numeric(1)))
  if (correction >= tolerance) stop("Reference modes did not converge")
  logdet <- function(x) as.numeric(determinant(x, logarithm = TRUE)$modulus)
  # Gaussian prior normalizer and Laplace integral constants cancel.
  laplace <- sum(vapply(current, function(t) t$loglik - logdet(t$information) / 2,
                        numeric(1))) + nrow(modes) * logdet(precision) / 2
  list(modes = modes, totals = current, laplace = laplace, iterations = iteration,
       correction = correction, simulated = TRUE, production_release = FALSE)
}
