# Tensor Chebyshev interpolation with an analytic remainder, followed by a
# coefficient-residual certificate for any low-rank factorization. A sampled
# SVD rank is never used as a uniform approximation guarantee.
# Kinds: the logistic mean, information and softplus, and for the
# complementary log-log link u/expm1(u), u^2/expm1(u), -log(1-exp(-u)) and
# u((u-1)e^u+1)/expm1(u)^2 of u=exp(t) (event score, Fisher information, event
# term and the event rows' observed information).
.model_series_kinds <- c("mean","information","softplus","cmean","cinformation","csoftplus","cobserved")

.model_logistic_series <- function(radius,kind=.model_series_kinds,tolerance=1e-12,factors=NULL,cache=NULL) {
  kind<-match.arg(kind)
  if(length(radius)!=2L||any(!is.finite(radius)|radius<0)||!is.finite(tolerance)||tolerance<=0)
    stop("Invalid logistic approximation rectangle",call.=FALSE)
  log_rho<-ifelse(radius==0,Inf,asinh(pi/(8*radius)))
  # The chosen ellipses lie inside |Im(a+b)| < pi/2. In that strip both
  # sigmoid and its information function have modulus at most one.
  magnitude<-switch(kind,softplus=sum(sqrt(radius^2+(pi/8)^2)*(radius>0))+log(2)+pi/2,
    csoftplus=sum(sqrt(radius^2+(pi/8)^2)*(radius>0))+pi/4+2.1,cmean=2.4,cinformation=2.4,cobserved=10.6,1)
  degree<-ifelse(radius==0,0,ceiling(log(32*magnitude/tolerance)/log_rho))
  bound<-function().Call("dsvert_series_bound",as.double(radius),as.integer(degree),
    match(kind,.model_series_kinds)-1L,PACKAGE="dsVert")
  certified<-bound()
  refinements<-0L
  while(certified[1]>tolerance/4) {
    refinements<-refinements+1L
    if(refinements>128L)stop("The link approximation could not meet its error bound. Check for extreme predictors or offsets and refit.",call.=FALSE)
    degree[radius>0]<-degree[radius>0]+4L;certified<-bound()
  }
  remainder<-function()certified[1]
  magnitude<-certified[2]
  count<-prod(degree+1)
  operations<-1024*(sum(degree)+1)^3*(1+sum(radius))*magnitude*count
  precision<-max(128L,ceiling(log2(operations/tolerance))+32L)
  signature<-digest::digest(list(radius,kind,degree,precision,tolerance),algo="sha256")
  saved<-if(is.null(cache))NULL else cache[[kind]]
  if(!is.null(saved)&&!identical(saved$signature,signature))saved<-NULL
  factor_signature<-if(is.null(factors))NULL else digest::digest(factors,algo="sha256")
  if(!is.null(saved)) {
    if(is.null(factors)&&!is.null(saved$candidate))return(saved$candidate)
    if(!is.null(factors)&&identical(saved$factor_signature,factor_signature))return(saved$verified)
  }
  # The coefficient matrix depends only on public parameters; a small process
  # memo shares it between models. Every proposal is still verified against it.
  computed<-if(!is.null(saved)&&identical(saved$signature,signature))saved$computed else .model_series_memo(signature,function()
    .Call("dsvert_chebyshev",as.double(radius),as.integer(degree),
      match(kind,.model_series_kinds)-1L,as.integer(precision),PACKAGE="dsVert"))
  if(is.null(saved))saved<-list(signature=signature,computed=computed)
  candidate<-is.null(factors)
  matrix_double<-computed[[1]][[1]]
  budget<-tolerance-remainder()-operations*2^(-precision)
  proposal<-function(matrix) {
    decomposition<-svd(matrix)
    # Singular values select a proposal; only the directed original-coefficient
    # residual below decides whether it is accurate enough.
    singular<-ifelse(decomposition$d>16*.Machine$double.eps*decomposition$d[1],decomposition$d,0)
    tails<-rev(cumsum(rev(singular)))-singular
    rank<-which(tails*sqrt(length(matrix))<=budget/4)[1]
    if(is.na(rank))rank<-length(decomposition$d)
    list(a=sweep(decomposition$u[,seq_len(rank),drop=FALSE],2,sqrt(decomposition$d[seq_len(rank)]),"*"),
      b=sweep(decomposition$v[,seq_len(rank),drop=FALSE],2,sqrt(decomposition$d[seq_len(rank)]),"*"))
  }
  if(candidate)factors<-proposal(matrix_double)
  previous<-Inf;expanded<-FALSE;refinements<-0L
  repeat {
    refinements<-refinements+1L
    if(refinements>32L)stop("The link factors could not meet their error bound. Check for extreme predictors or offsets and refit.",call.=FALSE)
    a<-factors$a;b<-factors$b;rank<-ncol(a)
    if(!is.matrix(a)||!is.matrix(b)||nrow(a)!=degree[1]+1L||nrow(b)!=degree[2]+1L||
       !length(rank)||rank<1L||ncol(b)!=rank||any(!is.finite(a))||any(!is.finite(b)))
      stop("Invalid logistic approximation factors",call.=FALSE)
    residual<-.Call("dsvert_series_residual",computed[[1]],a,b,as.integer(precision),PACKAGE="dsVert")+computed[[2]]
    # MPFR rounding in the residual sum/product is included separately.
    residual<-residual+operations*2^(-precision)
    if(residual<=budget)break
    if(!candidate||expanded)stop("The supplied logistic factors exceed the uniform error budget",call.=FALSE)
    if(residual<previous/2) {
      correction<-proposal(.Call("dsvert_series_remainder",computed[[1]],a,b,as.integer(precision),PACKAGE="dsVert"))
      factors<-list(a=cbind(a,correction$a),b=cbind(b,correction$b))
      previous<-residual
    } else {
      parts<-computed[[1]]
      if(nrow(matrix_double)>=ncol(matrix_double)) {
        a<-do.call(cbind,parts);b<-do.call(cbind,rep(list(diag(ncol(matrix_double))),length(parts)))
      } else {
        a<-do.call(cbind,rep(list(diag(nrow(matrix_double))),length(parts)))
        b<-do.call(cbind,lapply(parts,t))
      }
      factors<-list(a=a,b=b)
      expanded<-TRUE
    }
  }
  # The SVD tail is deliberately conservative. Remove a proposed component
  # only when the directed coefficient residual still certifies the entire
  # rectangle. No sampled values or singular-value cutoff authorize removal.
  if(candidate)while(rank>1L) {
    keep<-seq_len(rank-1L)
    smaller<-.Call("dsvert_series_residual",computed[[1]],a[,keep,drop=FALSE],b[,keep,drop=FALSE],
      as.integer(precision),PACKAGE="dsVert")+computed[[2]]+operations*2^(-precision)
    if(smaller>budget)break
    a<-a[,keep,drop=FALSE];b<-b[,keep,drop=FALSE];rank<-rank-1L;residual<-smaller
  }
  result<-list(a=a,b=b,radius=radius,kind=kind,degree=degree,rank=rank,
    error=remainder()+residual,interpolation=remainder(),coefficient_error=residual,
    arithmetic_precision=precision)
  if(!is.null(cache)) {
    if(candidate)saved$candidate<-result
    saved$factor_signature<-digest::digest(list(a=a,b=b),algo="sha256")
    saved$verified<-result;cache[[kind]]<-saved
  }
  result
}

.model_series_value <- function(x,coefficients) {
  n<-length(coefficients)-1L
  if(n==0L)return(rep(coefficients[1],length(x)))
  next1<-next2<-rep(0,length(x))
  for(j in seq.int(n+1L,2L)) {
    current<-2*x*next1-next2+coefficients[j];next2<-next1;next1<-current
  }
  x*next1-next2+coefficients[1]
}

.dsvert_series_memo <- new.env(parent=emptyenv())
.model_series_memo <- function(signature,compute) {
  hit<-.dsvert_series_memo[[signature]]
  if(!is.null(hit)){hit$used<-Sys.time();assign(signature,hit,envir=.dsvert_series_memo);return(hit$value)}
  value<-compute()
  keys<-ls(.dsvert_series_memo)
  if(length(keys)>=12L) {
    used<-vapply(keys,function(k)as.numeric(.dsvert_series_memo[[k]]$used),numeric(1))
    rm(list=keys[order(used)[seq_len(length(keys)-11L)]],envir=.dsvert_series_memo)
  }
  assign(signature,list(value=value,used=Sys.time()),envir=.dsvert_series_memo)
  value
}
