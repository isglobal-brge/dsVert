# Plaintext functional oracle for cost addendum A3, not an engine/dealer fit.
# It deliberately exposes no production producer. Protected entry, integer
# exit, the degree-two release and the influence guard must be composed before
# this schedule can be used by a real fit.
p5_cox_chain_pass <- function(uploads, time, status, beta, strata=rep(1L, uploads$n),
                              start=rep(-Inf, uploads$n), weights=rep(1, uploads$n),
                              offset=rep(0, uploads$n), final=FALSE, tile=64L) {
  n <- uploads$n
  stopifnot(length(beta)>0L, length(time)==n, length(status)==n, length(strata)==n,
    length(start)==n, length(weights)==n, length(offset)==n, all(start<time),
    all(status %in% 0:1), all(is.finite(time)), all(is.finite(weights)),
    all(weights>0), all(is.finite(offset)), !anyNA(strata), tile>=1L)
  strata <- as.character(strata)
  p <- length(beta)
  read <- function(rows) do.call(cbind,uploads$read(rows,uploads$revision))
  tiles <- split(seq_len(n),ceiling(seq_len(n)/tile))
  v <- eta <- numeric(n)
  score <- numeric(p)
  for(rows in tiles) {
    x <- read(rows)
    stopifnot(ncol(x)==p)
    eta[rows] <- drop(x%*%beta)+offset[rows]
    v[rows] <- weights[rows]*exp(eta[rows])
    score <- score+drop(crossprod(x,weights[rows]*status[rows]))
  }
  stopifnot(all(is.finite(v)),all(v>0))
  lambda <- numeric(n)
  outer <- matrix(0,p,p)
  log_risk <- 0
  events <- 0L
  for(s in unique(strata)) for(t in sort(unique(time[strata==s & status==1L]))) {
    risk <- strata==s & start<t & time>=t
    deaths <- strata==s & time==t & status==1L
    d <- sum(weights[deaths]); R <- sum(v[risk]); inverse <- 1/R
    stopifnot(is.finite(inverse),R>0)
    lambda[risk] <- lambda[risk]+d*inverse
    events <- events+1L
    if(final) {
      G <- numeric(p)
      for(rows in tiles) G <- G+drop(crossprod(read(rows),v[rows]*risk[rows]))
      mean <- G*inverse # E*p protected products in the eventual engine
      outer <- outer+d*tcrossprod(mean) # released sum belongs to the chain
      log_risk <- log_risk+d*log(R)
    }
  }
  information <- matrix(0,p,p)
  for(rows in tiles) {
    x <- read(rows); a <- v[rows]*lambda[rows]
    score <- score-drop(crossprod(x,a))
    if(final) information <- information+crossprod(x,x*a)
  }
  list(score=score,information=if(final)information-outer else NULL,
    loglik=if(final)sum(weights*status*eta)-log_risk else NULL, events=events,
    score_aggregation_engine_products=0L, final_mean_engine_products=if(final)events*p else 0L,
    first_moment_entries=if(final)events*p else 0L, second_moment_entries=0L,
    simulated=TRUE,production_release=FALSE,certificate=NULL)
}

p5_cox_chain_fit <- function(uploads, time, status, ..., maxit=200L) {
  p <- sum(vapply(uploads$read(1L,uploads$revision),ncol,integer(1)))
  beta <- numeric(p); B <- diag(1/uploads$n,p)
  pass <- function(beta,final=FALSE)p5_cox_chain_pass(uploads,time,status,beta,...,final=final)
  current <- pass(beta)
  for(iteration in seq_len(maxit)) {
    if(max(abs(current$score))<1e-11)break
    step <- drop(B%*%current$score)
    # Public coefficients; the sum of owner predictor-change maxima bounds
    # the whole predictor change. No likelihood/log evaluation in this loop.
    change <- 0
    for(part in uploads$read(seq_len(uploads$n),uploads$revision)) {
      cols <- seq_len(ncol(part))
      if(length(cols)) {
        change <- change+max(abs(part%*%step[cols]))
        step <- step[-cols]
      }
    }
    step <- drop(B%*%current$score)/max(1,4*change)
    next_beta <- beta+step
    next_pass <- pass(next_beta)
    y <- current$score-next_pass$score
    sy <- sum(step*y)
    if(sy>0) {
      V <- diag(p)-tcrossprod(step,y)/sy
      B <- V%*%B%*%t(V)+tcrossprod(step)/sy
    } else B <- diag(1/uploads$n,p)
    beta <- next_beta;current <- next_pass
  }
  if(max(abs(current$score))>=1e-11)stop("Plaintext Cox reference did not converge")
  final <- pass(beta,TRUE)
  list(coefficients=beta,se=sqrt(diag(solve(final$information))),loglik=final$loglik,
    passes=iteration,final=final,simulated=TRUE,production_release=FALSE,certificate=NULL)
}
