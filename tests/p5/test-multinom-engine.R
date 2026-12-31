# One synthetic fit per watchdog command. No package or registration changes.
# Usage: Rscript tests/p5/test-multinom-engine.R BINARY SCRATCH OWNERS [CLASSES] [covariates]
args <- commandArgs(TRUE)
library(jsonlite);library(nnet)
binary <- normalizePath(args[1]);root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
owners <- as.integer(args[3]);classes <- if(length(args)>=4L)as.integer(args[4]) else 3L
stopifnot(owners %in% 2:3,classes %in% 3:4)
X <- cbind(1,rep(c(-1,1),each=30))
y <- c(rep(0:2,c(10,10,10)),rep(0:2,c(10,9,11)))
if(classes==4L) {y <- rep(0:3,c(6,5,6,7));X <- cbind(1,rep(0,length(y)))}
columns <- 0:1
if(length(args)>=5L && args[5]=="covariates") {
 stopifnot(classes==3L)
 design <- expand.grid(x=c(-1,1),z=c(-1,1))
 X <- cbind(1,as.matrix(design[rep(1:4,each=30),]))
 y <- c(rep(rep(0:2,each=10),3),rep(0:2,c(10,9,11)))
 columns <- if(owners==2L)c(0L,0L,1L) else 0:2
}
input <- file.path(root,"input.json");output <- file.path(root,"output.json")
write_json(list(X=X,Y=y,Owners=owners,Classes=classes,ColumnOwners=columns),input,auto_unbox=TRUE)
status <- system2(binary,c("-test.run=^TestMultinomEngineFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_MULTINOM_INPUT=",input),paste0("DSVERT_P5_MULTINOM_OUTPUT=",output),
       paste0("GOMAXPROCS=",Sys.getenv("GOMAXPROCS","1")),"GOMEMLIMIT=1400MiB"),
 stdout=file.path(root,"multinom.log"),stderr=file.path(root,"multinom.err"),timeout=880)
if(status!=0 && (status==124 || any(grepl("timed out",readLines(file.path(root,"multinom.err"),warn=FALSE)))))
  cat("P5_CENSORED_TIME: native multinomial fixture reached its deadline.\n")
stopifnot(status==0);actual <- fromJSON(output)
d <- data.frame(x=X[,2],y=factor(y))
form <- if(classes==3L)y~x else y~1
if(ncol(X)==3L) {d$z<-X[,3];form<-y~x+z}
reference <- multinom(form,d,trace=FALSE,Hess=TRUE,maxit=10000,reltol=1e-16,abstol=0)
errors <- c(coefficient=max(abs(actual$coefficients-as.vector(t(coef(reference))))),
            se=max(abs(actual$se-as.vector(t(summary(reference)$standard.errors)))),
            loglik=abs(actual$loglik-as.numeric(logLik(reference))))
stopifnot(all(errors[1:2]<1e-8),errors[3]<1e-8*max(1,abs(logLik(reference))),
 actual$certificate$Complete,actual$certificate$Pass,!actual$production_release)
actual$reference_errors <- as.list(errors)
write_json(actual,file.path(root,"multinom-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Multinomial fit matches nnet::multinom with a whole-fit certificate.\n")
