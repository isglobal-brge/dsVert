# Step 25 total only: this oracle neither releases a guard bit nor approves a
# model. tau=0.5 belongs to dealer tests, pending the remaining guard definition.
p5_guard_total <- function(uploads, information_inverse, weights = rep(1, uploads$n),
                            tile = 64L, revision = uploads$revision) {
  stopifnot(is.matrix(information_inverse), isSymmetric(information_inverse),
            all(is.finite(information_inverse)), length(weights) == uploads$n,
            all(is.finite(weights)), all(weights >= 0), tile >= 1L)
  total <- 0; count <- 0L; maximum_rows <- 0L
  for (start in seq.int(1L, uploads$n, by = as.integer(tile))) {
    rows <- seq.int(start, min(uploads$n, start + tile - 1L))
    parts <- uploads$read(rows, revision)
    x <- do.call(cbind, parts)
    if (ncol(x) != ncol(information_inverse)) stop("Guard design shape mismatch")
    h <- weights[rows] * rowSums((x %*% information_inverse) * x)
    total <- total + sum(h*h)
    count <- count + length(rows); maximum_rows <- max(maximum_rows, length(rows))
  }
  list(S = total, rows = count, maximum_tile_rows = maximum_rows,
       upload_revision = revision, simulated = TRUE, released = FALSE)
}
