# Test-only step 22 oracle. Outcome-side masks are generated one at a time;
# they are never returned or stored as an n by event-count matrix.
p5_cox_first <- function(uploads, time, status, outcome, beta, start = rep(-Inf, uploads$n),
                          strata = rep(1L, uploads$n), weights = rep(1, uploads$n),
                          offset = rep(0, uploads$n), weight_owner = outcome,
                          offset_owner = outcome, tile = 64L,
                          revision = uploads$revision) {
  n <- uploads$n
  if (!outcome %in% uploads$owners || !identical(names(beta), uploads$owners))
    stop("Outcome or coefficient owner mismatch")
  if (any(unlist(beta) != 0) || !identical(weight_owner, outcome) ||
      !identical(offset_owner, outcome)) stop("Cox first pass is not eligible")
  stopifnot(length(time) == n, length(status) == n, length(start) == n,
            length(strata) == n, length(weights) == n, length(offset) == n,
            all(is.finite(time)), all(start < time), all(status %in% 0:1),
            all(weights > 0), all(is.finite(weights)), all(is.finite(offset)),
            !anyNA(strata), tile >= 1L)
  p <- sum(lengths(beta))
  score <- rep(0, p); information <- matrix(0, p, p)
  loglik <- 0; events <- 0L; maximum_rows <- 0L
  read <- function(rows) {
    parts <- uploads$read(rows, revision)
    if (any(vapply(parts, ncol, integer(1)) != lengths(beta))) stop("Column shape mismatch")
    do.call(cbind, parts)
  }
  for (s in unique(strata)) {
    for (t in sort(unique(time[strata == s & status == 1L]))) {
      events <- events + 1L
      risk <- 0; first <- rep(0, p); second <- matrix(0, p, p)
      death <- 0; observed <- rep(0, p); linear <- 0
      for (at in seq.int(1L, n, by = as.integer(tile))) {
        rows <- seq.int(at, min(n, at + tile - 1L))
        maximum_rows <- max(maximum_rows, length(rows))
        x <- read(rows)
        r <- strata[rows] == s & start[rows] < t & time[rows] >= t
        d <- strata[rows] == s & time[rows] == t & status[rows] == 1L
        # O knows these entire risk weights. The sums of x times those
        # weights simulate the ordinary chain totals, with no MPC reciprocal.
        v <- weights[rows] * exp(offset[rows]) * r
        if (any(!is.finite(v))) stop("Reference numerical range exhausted")
        risk <- risk + sum(v)
        first <- first + drop(crossprod(x, v))
        second <- second + crossprod(x, x * v)
        dw <- weights[rows] * d
        death <- death + sum(dw)
        observed <- observed + drop(crossprod(x, dw))
        linear <- linear + sum(dw * offset[rows])
      }
      if (!is.finite(risk) || risk <= 0) stop("Empty event risk set")
      score <- score + observed - death * first / risk
      information <- information + death * (second / risk - tcrossprod(first / risk))
      loglik <- loglik + linear - death * log(risk)
    }
  }
  list(score = score, information = information, loglik = loglik,
       events = events, reciprocal_count = 0L, maximum_tile_rows = maximum_rows,
       simulated = TRUE, method = "breslow", production_release = FALSE)
}
