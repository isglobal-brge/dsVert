# Draft-2 numerical oracle only. This file never creates protected shares and
# must not be used as evidence of H3-H5 protocol execution or cost.
source("tests/p5/joint-guard-reference.R")

p5_exact_prepare <- function(parts, eligible=NULL, k=3L, intercept=TRUE) {
  parts <- lapply(parts,as.matrix); owners <- length(parts); n <- nrow(parts[[1]])
  stopifnot(owners %in% 2:3, k>=2L, n>=k, all(vapply(parts,nrow,integer(1))==n))
  if(is.null(eligible))eligible <- rep(list(rep(TRUE,n)),owners)
  stopifnot(length(eligible)==owners,all(lengths(eligible)==n))
  eligible <- lapply(seq_len(owners),function(o)as.logical(eligible[[o]]) & complete.cases(parts[[o]]))
  basis <- list(); local <- numeric(owners)
  for(o in seq_len(owners)) {
    rows <- which(eligible[[o]]); x <- parts[[o]][rows,,drop=FALSE]
    stopifnot(length(rows)>=k,all(is.finite(x)))
    local[o] <- .model_leverage_top(cbind(1,x),k)
    if(intercept) {
      if(o==1L)x <- cbind(1,x) else if(ncol(x))x <- sweep(x,2,colMeans(x),"-")
    }
    q <- qr(x,tol=1e-7); z <- qr.Q(q)[,seq_len(q$rank),drop=FALSE]
    full <- matrix(0,n,ncol(z)); full[rows,] <- z; basis[[o]] <- full
  }
  Z <- do.call(cbind,basis); joint <- Reduce(`&`,eligible)
  pooled <- do.call(cbind,parts)[joint,,drop=FALSE]
  if(intercept)pooled <- cbind(1,pooled)
  list(Z=Z[joint,,drop=FALSE],local=local,owners=owners,k=k,
       pooled_top=.model_leverage_top(pooled,k),n=n)
}

p5_exact_numeric <- function(prepared, keep_h=FALSE) {
  d <- prepared; p <- ncol(d$Z); m <- d$owners
  q <- function(x,f)round(x*2^f)/2^f
  Z <- q(d$Z,30L); C <- crossprod(Z); X <- q(diag(p)/m,40L)
  # Fixed schedule, including after convergence. Each matrix product is
  # rounded, unlike the supplied illustrative R script's outer product only.
  for(step in seq_len(40L))X <- q(X %*% (2*diag(p)-q(C %*% X,40L)),40L)
  residual <- sum((diag(p)-C%*%X)^2); inverse_norm <- sqrt(sum(X*X))
  # Conservative interpretation of "condition number at most 2^16": local
  # QR gives ||Z|| <= sqrt(m). Input rounding changes this by <= e. With
  # ||I-CX|| <= r, ||C^-1|| <= ||X||/(1-r). Reserve r in the norm limit.
  e <- sqrt(d$n*p)*2^-31; r <- 2^-20
  inverse_limit <- 2^16*(1-r)/(sqrt(m)+e)^2
  condition <- is.finite(residual) && is.finite(inverse_norm) &&
    residual < r^2 && inverse_norm < inverse_limit
  h <- rowSums(q(Z %*% X,40L)*Z)
  h <- q(h,40L)
  top <- sum(head(sort(ceiling(h*2^16),decreasing=TRUE),d$k-1L))/2^16
  # Keep the supplied oracle's allowance explicitly labelled. It is not a
  # certified end-to-end bound for stochastic shared arithmetic.
  list(top=top,condition=condition,residual=residual,inverse_norm=inverse_norm,
       inverse_limit=inverse_limit,delta=2^-12,local=d$local,pooled_top=d$pooled_top,
       n=d$n,p=p,owners=m,k=d$k,steps=40L,h=if(keep_h)ceiling(h*2^16) else NULL)
}

p5_exact_decision <- function(base,rho=1) {
  stopifnot(is.finite(rho),rho>=1)
  local <- all(rho*base$local < .9)
  exact <- is.finite(base$pooled_top) && rho*base$pooled_top < .9
  list(local=local,exact=exact,pass=local && base$condition &&
         is.finite(base$top) && rho*base$top < .9-base$delta)
}
