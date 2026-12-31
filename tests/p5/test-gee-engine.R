# One bounded native fixture per command; no registered method uses this path.
# Usage: Rscript tests/p5/test-gee-engine.R BINARY SCRATCH FAMILY OWNERS [BACKEND]
args <- commandArgs(TRUE)
library(jsonlite);library(geepack)
binary <- normalizePath(args[1]);root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
family <- args[3];owners <- as.integer(args[4]);stopifnot(family %in% c("binomial","poisson"),owners %in% 2:3)
backend <- if(length(args)>=5L)args[5] else "MASCOT"
stopifnot(backend %in% c("MASCOT","dealer"))
clusters <- if(length(args)>=6L)as.integer(args[6]) else 24L
stopifnot(length(clusters)==1L,!is.na(clusters),clusters>=24L,clusters%%4L==0L)
set.seed(5361);n <- clusters*4L
X <- cbind(x=rep(c(-1,-1,1,1),each=clusters),z=rep(c(-1,1,-1,1),each=clusters))
totals <- if(family=="binomial")rep(clusters/2,4)+c(0,0,0,1) else rep(clusters,4)+c(-1,0,0,1)
y <- unlist(lapply(totals,function(total) {
  if(family=="binomial")sample(c(rep(1,total),rep(0,clusters-total))) else {
    out <- rep(1,clusters);out[1:6] <- 0;out[7:12] <- 2;out[13] <- out[13]+total-clusters;sample(out)
  }
}))
cluster <- rep(seq_len(clusters)-1L,each=4)
input <- file.path(root,"input.json");output <- file.path(root,"output.json")
write_json(list(X=X,Y=y,Cluster=cluster,Owners=owners,Family=family,Backend=backend),input,auto_unbox=TRUE)
status <- system2(binary,c("-test.run=^TestGEEEngineFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_GEE_INPUT=",input),paste0("DSVERT_P5_GEE_OUTPUT=",output),paste0("GOMAXPROCS=",Sys.getenv("GOMAXPROCS","1")),"GOMEMLIMIT=1400MiB"),
 stdout=file.path(root,"gee.log"),stderr=file.path(root,"gee.err"),timeout=880)
if(status!=0 && (status==124 || any(grepl("timed out",readLines(file.path(root,"gee.err"),warn=FALSE)))))
  cat("P5_CENSORED_TIME: native GEE fixture reached its deadline.\n")
stopifnot(status==0);actual <- fromJSON(output)
d <- data.frame(x=X[,1],z=X[,2],y=y,cluster=cluster)
reference <- geeglm(y~x+z-1,id=cluster,data=d,family=family,corstr="independence",control=geese.control(epsilon=1e-14,maxit=100))
errors <- c(coefficient=max(abs(actual$coefficients-coef(reference))),se=max(abs(actual$se-sqrt(diag(vcov(reference))))))
stopifnot(all(errors<1e-8),actual$certificate$Complete,actual$certificate$Pass,!actual$production_release,actual$bulk_engine_products==0,actual$guard_integrated,actual$guards$start$pass,actual$guards$final$pass,
 actual$guards$start$released_bits==1,actual$guards$final$released_bits==1,
 !actual$guards$start$M_released,!actual$guards$final$M_released)
stopifnot(actual$preprocessing$backend==backend)
actual$native_heap_soft_limit <- "1400MiB; RSS watchdog remains authoritative"
actual$reference_errors <- as.list(errors)
mu <- as.numeric(fitted(reference))
w <- if(family=="binomial")mu*(1-mu) else mu
M <- solve(crossprod(X,w*X))
h <- w*rowSums((X%*%M)*X)
h0 <- rowSums((X%*%solve(crossprod(X)))*X)
stopifnot(sum(sort(h,decreasing=TRUE)[1:4])<.5,
  4*sum(h0*h0)*(if(family=="poisson")256/225 else 15/14)^2<.25,
  sum(abs(actual$coefficients))<(if(family=="poisson")1/16 else 1/8))
actual$guard_reference <- list(top_four=sum(sort(h,decreasing=TRUE)[1:4]),
  start_band_upper=4*sum(h0*h0)*(if(family=="poisson")256/225 else 15/14)^2)
write_json(actual,file.path(root,"gee-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Canonical independence GEE and sandwich match geeglm with a numerical certificate.\n")
