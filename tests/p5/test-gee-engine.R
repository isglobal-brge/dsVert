# One bounded native fixture per command; no registered method uses this path.
# Usage: Rscript tests/p5/test-gee-engine.R BINARY SCRATCH FAMILY OWNERS
args <- commandArgs(TRUE)
library(jsonlite);library(geepack)
binary <- normalizePath(args[1]);root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
family <- args[3];owners <- as.integer(args[4]);stopifnot(family %in% c("binomial","poisson"),owners %in% 2:3)
set.seed(5361);n <- 96L
X <- cbind(x=rep(c(-1,-1,1,1),each=24),z=rep(c(-1,1,-1,1),each=24))
y <- unlist(lapply(if(family=="binomial")c(12,12,12,13) else c(23,24,24,25),function(total) {
  if(family=="binomial")sample(c(rep(1,total),rep(0,24-total))) else {
    out <- rep(1,24);out[1:6] <- 0;out[7:12] <- 2;out[13] <- out[13]+total-24;sample(out)
  }
}))
cluster <- rep(0:23,each=4)
input <- file.path(root,"input.json");output <- file.path(root,"output.json")
write_json(list(X=X,Y=y,Cluster=cluster,Owners=owners,Family=family),input,auto_unbox=TRUE)
status <- system2(binary,c("-test.run=^TestGEEEngineFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_GEE_INPUT=",input),paste0("DSVERT_P5_GEE_OUTPUT=",output),paste0("GOMAXPROCS=",Sys.getenv("GOMAXPROCS","1"))),
 stdout=file.path(root,"gee.log"),stderr=file.path(root,"gee.err"),timeout=880)
if(status!=0 && (status==124 || any(grepl("timed out",readLines(file.path(root,"gee.err"),warn=FALSE)))))
  cat("P5_CENSORED_TIME: native GEE fixture reached its deadline.\n")
stopifnot(status==0);actual <- fromJSON(output)
d <- data.frame(x=X[,1],z=X[,2],y=y,cluster=cluster)
reference <- geeglm(y~x+z-1,id=cluster,data=d,family=family,corstr="independence",control=geese.control(epsilon=1e-14,maxit=100))
errors <- c(coefficient=max(abs(actual$coefficients-coef(reference))),se=max(abs(actual$se-sqrt(diag(vcov(reference))))))
stopifnot(all(errors<1e-8),actual$certificate$Complete,actual$certificate$Pass,!actual$production_release,actual$engine_products==0)
actual$reference_errors <- as.list(errors)
write_json(actual,file.path(root,"gee-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Canonical independence GEE and sandwich match geeglm with a numerical certificate.\n")
