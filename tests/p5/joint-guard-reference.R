# Step-M synthetic preparation and plain-R numerical oracle. Owner blocks are
# frozen before whitening; both the tested model total and guard use that same
# snapshot. Never sourced by a registered method.
source("R/modelLeverage.R")

p5_guard_designs <- function() {
  # Reuse exactly the seven generators measured for layer one, without running
  # that benchmark's main loop or its installed-package setup.
  env <- new.env(parent=globalenv())
  names <- c("levels_of","dummies","binary","fill","designs")
  for(expr in parse("bench/leverage/refusals.R"))
    if(is.call(expr) && identical(expr[[1]],as.name("<-")) && as.character(expr[[2]]) %in% names)
      eval(expr,env)
  env$designs
}

p5_joint_guard <- function(parts, eligible=NULL, k=3L, rho=1, intercept=TRUE, name="guard", final_rho=rho) {
  stopifnot(length(parts)%in%2:3,k>=2,rho>=1,final_rho>=1)
  # R's ordinary value semantics freeze the input when the caller edits it.
  parts <- lapply(parts,as.matrix); owners <- length(parts); n <- nrow(parts[[1]])
  stopifnot(all(vapply(parts,nrow,integer(1))==n))
  if(is.null(eligible))eligible <- rep(list(rep(TRUE,n)),owners)
  stopifnot(length(eligible)==owners,all(lengths(eligible)==n))
  eligible <- lapply(seq_len(owners),function(o)as.logical(eligible[[o]]) & complete.cases(parts[[o]]))
  basis <- list(); a <- local <- numeric(owners); revisions <- character(owners)
  for(o in seq_len(owners)) {
    revisions[o] <- as.character(openssl::sha256(serialize(list(parts[[o]],eligible[[o]],intercept),NULL)))
    rows <- which(eligible[[o]]); x <- parts[[o]][rows,,drop=FALSE]
    stopifnot(length(rows)>=k,all(is.finite(x)))
    # Keep production layer one's rank and exact-alias handling, including its
    # intercept check even for a model requested without an intercept.
    local[o] <- .model_leverage_top(cbind(1,x),k)
    if(intercept) {
      if(o==1L)x <- cbind(1,x) else if(ncol(x))x <- sweep(x,2,colMeans(x),"-")
    }
    q <- qr(x,tol=1e-7)
    z <- qr.Q(q)[,seq_len(q$rank),drop=FALSE]
    stopifnot(all(colSums(z*z)<=4))
    h <- rowSums(z*z)
    a[o] <- sum(head(sort(h,decreasing=TRUE),k-1L)) + 64*.Machine$double.eps*max(1,ncol(z))*(k-1L)
    full <- matrix(0,n,ncol(z)); full[rows,] <- z; basis[[o]] <- full
  }
  Z <- do.call(cbind,basis); p <- ncol(Z); joint <- Reduce(`&`,eligible)
  C <- crossprod(Z[joint,,drop=FALSE]); E <- diag(p)-C
  trace8 <- function(E) { E2 <- E%*%E; E4 <- E2%*%E2; sum(E4*E4) }
  s <- rho*sum(a)/.9
  original <- all(rho*local<.9) && s<1 && trace8(E)<(1-s)^8
  Q <- round(Z*2^20); aq <- ceiling(a*2^40)
  Cq <- crossprod(Q[joint,,drop=FALSE])/2^40
  margin <- ceiling(p*(2^23*ceiling(sqrt(n))+n)/4)/2^40
  gap <- 1-rho*sum(aq)/(.9*2^40)-margin
  pass <- all(rho*local<.9) && gap>0 && trace8(diag(p)-Cq)<gap^8
  # A separate exact-design QR measures false refusals; it never feeds the
  # native decision, nor supplies a matrix or leverage to the owners.
  X <- do.call(cbind,parts)[joint,,drop=FALSE]
  if(intercept)X <- cbind(1,X)
  pooled <- .model_leverage_top(X,k)
  request <- list(Name=name,Rho=as.character(rho),FinalRho=as.character(final_rho),Owners=owners,K=k,
    Q=Q,ColumnOwners=rep(seq_len(owners)-1L,vapply(basis,ncol,integer(1))),Eligible=eligible,
    A=sprintf("%.0f",aq),LocalPass=as.list(is.finite(local)&rho*local<.9),Revisions=revisions)
  list(request=request,reference=list(pass=pass,final_pass=pass&&final_rho<=rho,original_G5=original,
    layer_one=all(rho*local<.9),local_top=local,joint_top=pooled,exact_joint_pass=is.finite(pooled)&&rho*pooled<.9,
    s=s,trace8=trace8(E),quantized_trace8=trace8(diag(p)-Cq),gap=gap,rounding_allowance=margin,
    n=n,p=p,owners=owners,k=k,rho=rho,intercept=intercept))
}

p5_split_columns <- function(x, owners) {
  groups <- cut(seq_len(ncol(x)),breaks=owners,labels=FALSE)
  lapply(seq_len(owners),function(o)x[,groups==o,drop=FALSE])
}
