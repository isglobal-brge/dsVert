# Test-only oracles: neither releases a guard bit nor approves a model.
# Draft 2 keeps the information inverse in the engine, after the fourth
# moments are formed from the immutable uploads.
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

p5_fourth_totals <- function(uploads,weights=rep(1,uploads$n),tile=64L,revision=uploads$revision) {
  stopifnot(length(weights)==uploads$n,all(is.finite(weights)),all(weights>=0),tile>=1L)
  indices <- totals <- NULL
  for(start in seq.int(1L,uploads$n,by=as.integer(tile))) {
    rows <- seq.int(start,min(uploads$n,start+tile-1L))
    x <- do.call(cbind,uploads$read(rows,revision))
    if(is.null(indices)) {
      indices <- utils::combn(ncol(x)+3L,4L)-0:3
      totals <- numeric(ncol(indices))
    }
    for(j in seq_along(totals))totals[j] <- totals[j]+sum(weights[rows]^2*
      x[,indices[1,j]]*x[,indices[2,j]]*x[,indices[3,j]]*x[,indices[4,j]])
  }
  list(indices=indices,totals=totals,upload_revision=revision,simulated=TRUE,released=FALSE)
}

p5_guard_contract <- function(fourth,information_inverse) {
  stopifnot(isSymmetric(information_inverse),all(is.finite(information_inverse)),
    max(fourth$indices)<=nrow(information_inverse))
  m <- information_inverse
  coefficient <- apply(fourth$indices,2L,function(i) {
    permutations <- factorial(4)/prod(factorial(as.integer(table(i))))
    permutations/3*(m[i[1],i[2]]*m[i[3],i[4]]+
      m[i[1],i[3]]*m[i[2],i[4]]+m[i[1],i[4]]*m[i[2],i[3]])
  })
  list(S=sum(coefficient*fourth$totals),entries=length(fourth$totals),
    upload_revision=fourth$upload_revision,simulated=TRUE,released=FALSE)
}

p5_guard_reference_decision <- function(S,h,k=5L,tau=.5,rho=1) {
  stopifnot(k>=2L,tau>0,rho>=1,all(h>=0),S>=0)
  if((k-1)*S*rho^2<tau^2)return("sufficient")
  if(sum(head(sort(h,decreasing=TRUE),k-1L))<tau)return("fallback-pass")
  "refuse"
}
