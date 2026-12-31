# Numerical TOTALS fixture, not a fitted model or a completed-fit certificate.
# Usage: Rscript test-scale-totals.R BINARY SCRATCH FAMILY OWNERS [N P K CORRELATION]
args <- commandArgs(TRUE)
library(jsonlite)
binary <- normalizePath(args[1]); root <- normalizePath(args[2],mustWork=FALSE)
family <- args[3]; owners <- as.integer(args[4]); n <- if(length(args)>4) as.integer(args[5]) else 120L
p <- if(length(args)>5) as.integer(args[6]) else 3L
K <- if(length(args)>6) as.integer(args[7]) else 4L
correlation <- if(length(args)>7) args[8] else "exchangeable"
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(20261231)
# Factor and no-intercept design can be selected without a separate code path.
d <- data.frame(x=runif(n,-1,1),g=factor(rep(letters[1:3],length.out=n)))
X <- if(p==3L) model.matrix(~0+g,d) else cbind(1,matrix(runif(n*(p-1L),-1,1),n,p-1L))
beta <- rep(.02,p); columnOwners <- (seq_len(p)-1L)%%owners
if(family=="multinomial") {
 beta <- rep(beta,K-1L)*rep(seq_len(K-1L),each=p)
 eta <- cbind(0,X%*%t(matrix(beta,K-1L,p,byrow=TRUE)))
 probability <- exp(eta)/rowSums(exp(eta));y <- sample.int(K,n,TRUE)-1L
 request <- list(X=X,Y=y,Owners=owners,ColumnOwners=columnOwners,Classes=K,Box=1L,Beta=beta,Final=TRUE,Fraction=80L)
 q <- length(beta);score <- as.vector(crossprod(X,model.matrix(~factor(y,levels=0:(K-1L))-1)[,-1,drop=FALSE]-probability[,-1,drop=FALSE]))
 information <- matrix(0,q,q)
 for(c in seq_len(K-1L))for(e in seq_len(K-1L))information[(c-1L)*p+seq_len(p),(e-1L)*p+seq_len(p)] <- crossprod(X,probability[,c+1L]*((c==e)-probability[,e+1L])*X)
 reference <- list(score=score,information=information)
 test <- "TestScaleMultinomialFile"
} else {
 # Unequal clusters and public missing visits; eligibility can independently
 # hide a visit on the exchangeable/independence route.
 cluster <- (seq_len(n)-1L)%/%5L;wave <- (seq_len(n)-1L)%%5L
 eta <- as.vector(X%*%beta)
 y <- switch(family,gaussian=rnorm(n,eta,.5),poisson=pmin(rpois(n,exp(eta)),4),binomial=rbinom(n,1,plogis(eta)))
 alpha <- if(correlation=="independence") numeric() else if(correlation=="unstructured") rep(.08,10) else .08
 eligible <- replicate(owners,rep(1L,n),simplify=FALSE)
 if(correlation%in%c("independence","exchangeable") && !nzchar(Sys.getenv("DSVERT_SCALE_TOTAL_PUBLIC_FRAME"))) eligible[[owners]][seq(5,n,by=15)] <- 0L
 keep <- Reduce(`&`,eligible)
 request <- list(X=X,Y=y,Owners=owners,ColumnOwners=columnOwners,Box=1L,Beta=beta,Family=family,Correlation=correlation,Cluster=cluster,Wave=wave,Eligibility=if(nzchar(Sys.getenv("DSVERT_SCALE_TOTAL_PUBLIC_FRAME")))NULL else eligible,PublicPattern=TRUE,Alpha=I(alpha),Final=TRUE,Fraction=if(family=="binomial")128L else 80L)
 v <- switch(family,gaussian=rep(1,n),poisson=exp(eta),binomial=plogis(eta)*(1-plogis(eta)))
 mu <- switch(family,gaussian=eta,poisson=exp(eta),binomial=plogis(eta))
 e <- (y-mu)/sqrt(v);e[!keep] <- 0;D <- X*sqrt(v);D[!keep,] <- 0
 score <- numeric(p);bread <- meat <- matrix(0,p,p)
 for(c in unique(cluster)) {
  ix <- which(cluster==c & keep);m <- length(ix);if(!m)next
  R <- if(correlation=="independence") diag(m) else if(correlation=="ar1") alpha^abs(outer(wave[ix],wave[ix],`-`)) else matrix(alpha[1],m,m)
  diag(R) <- 1;inv <- solve(R);U <- crossprod(D[ix,,drop=FALSE],inv%*%e[ix]);score <- score+as.vector(U)
  bread <- bread+crossprod(D[ix,,drop=FALSE],inv%*%D[ix,,drop=FALSE]);meat <- meat+tcrossprod(U)
 }
 reference <- list(score=score,bread=bread,meat=meat,pearson_square=sum(e^2),count=sum(keep))
 test <- "TestScaleGEEFile"
}
if(nzchar(Sys.getenv("DSVERT_SCALE_TOTAL_PUBLIC_FRAME")))request$Eligibility <- NULL
input <- file.path(root,"input.json");output <- file.path(root,"output.json")
write_json(request,input,auto_unbox=TRUE,digits=16)
rc <- system2(binary,c(paste0("-test.run=^",test,"$"),"-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_SCALE_INPUT=",input),paste0("DSVERT_SCALE_OUTPUT=",output),"GOMEMLIMIT=1250MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=875)
stopifnot(rc==0)
a <- fromJSON(output,simplifyVector=FALSE)
rat <- function(v) {
 s <- strsplit(v,"/",fixed=TRUE)[[1]]
 if(length(s)==1) return(as.numeric(s))
 sign <- if(substr(s[1],1,1)=="-") -1 else 1
 s[1] <- sub("^-","",s[1])
 take <- pmin(nchar(s),16L)
 sign*(as.numeric(substr(s[1],1,take[1]))/as.numeric(substr(s[2],1,take[2])))*10^((nchar(s[1])-take[1])-(nchar(s[2])-take[2]))
}
values <- function(x) if(!is.null(x$value))rat(x$value) else vapply(x,values,numeric(1))
errors <- c();bounds <- c()
for(name in names(reference)) {
 actual <- a[[name]]; ref <- reference[[name]]
 if(is.matrix(ref)) {
  got <- t(vapply(actual,values,numeric(ncol(ref))))
  bound <- t(vapply(actual,function(row)vapply(row,function(v)rat(v$error),numeric(1)),numeric(ncol(ref))))
 } else {got <- values(actual);bound <- if(!is.null(actual$error))rat(actual$error) else vapply(actual,function(v)rat(v$error),numeric(1))}
 error <- max(abs(got-ref));errors[name] <- error;bounds[name] <- max(bound)
 # Pooled binary64 reference arithmetic also has rounding. It is not the
 # mathematical certificate, which comes from the exact-rational graph.
 stopifnot(all(abs(got-ref)<=bound+1e-10*max(1,max(abs(ref)))),error<1e-8)
}
stopifnot(!a$whole_fit_certificate,!a$guard_integrated,!a$production_release,a$share_layer$slot_openings==0)
if(family!="multinomial") {
 if(correlation=="independence")stopifnot(is.null(a$cluster_square),is.null(a$pair_count_twice),is.null(a$correlation_pairs))
 if(correlation=="ar1") {
  stopifnot(length(a$correlation_pairs)==max(wave))
  for(lag in seq_len(max(wave))) {
   total <- 0;count <- 0L
   for(c in unique(cluster)) {ix<-which(cluster==c & keep);for(i in ix) {j<-ix[wave[ix]==wave[i]+lag];if(length(j)) {total<-total+e[i]*e[j];count<-count+1L}}}
   pair<-a$correlation_pairs[[lag]]
   stopifnot(pair$lag==lag,pair$count==count,abs(rat(pair$total$value)-total)<1e-8)
  }
 }
}
write_json(list(scope="supplied-parameter totals only; not a fitted model",family=family,correlation=if(family=="multinomial")NULL else correlation,n=n,p=p,classes=K,owners=owners,errors=as.list(errors),absolute_error_bounds=as.list(bounds),measurement=a$share_layer),file.path(root,"comparison.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
