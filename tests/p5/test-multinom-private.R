# Synthetic private eligibility intersection, protected admission and guard.
# Usage: Rscript tests/p5/test-multinom-private.R BINARY SCRATCH OWNERS [refuse]
args<-commandArgs(TRUE);library(jsonlite);library(nnet)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE);owners<-as.integer(args[3]);scenario<-if(length(args)>=4L)args[4] else "fit";refuse<-scenario!="fit";stopifnot(scenario %in% c("fit","refuse","rare"))
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
y<-c(rep(0:2,c(40,39,41)),rep(0:2,8));eligible<-lapply(seq_len(owners),function(o)as.integer(seq_along(y)<=120|((seq_along(y)-121)%%owners)!=o-1L))
if(scenario=="refuse") {
 y[1:64]<-rep(0:2,c(21,21,22))
 for(o in seq_len(owners))eligible[[o]][seq_along(y)>64]<-0L
}
if(scenario=="rare")y[1:120]<-rep(0:2,c(118,1,1))
keep<-Reduce(`&`,eligible);input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(list(Y=y,Eligibility=eligible,Owners=owners),input,auto_unbox=TRUE)
status<-system2(binary,c("-test.run=^TestPrivateMultinomialFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_PRIVATE_MULTI_INPUT=",input),paste0("DSVERT_P5_PRIVATE_MULTI_OUTPUT=",output)),stdout=file.path(root,"multinom.log"),stderr=file.path(root,"multinom.err"),timeout=880)
stopifnot(status==0);actual<-fromJSON(output)
if(refuse) {
 stopifnot(!actual$admitted,is.null(actual$coefficients),is.null(actual$se),is.null(actual$loglik),actual$admission_released_bits==1,!actual$M_released)
 write_json(actual,file.path(root,"refusal.json"),pretty=TRUE,auto_unbox=TRUE)
 cat("Private multinomial admission/guard refusal verified.\n")
} else {
 reference<-multinom(factor(y)~1,data=data.frame(y=y[keep]),trace=FALSE,Hess=TRUE,maxit=10000,reltol=1e-16,abstol=0)
 errors<-c(coefficient=max(abs(actual$coefficients-as.vector(coef(reference)))),se=max(abs(actual$se-as.vector(summary(reference)$standard.errors))),loglik=abs(actual$loglik-as.numeric(logLik(reference))))
 stopifnot(all(errors[1:2]<1e-8),errors[3]<1e-8*max(1,abs(logLik(reference))),actual$admitted,actual$guard_integrated,!actual$M_released,actual$certificate$Complete,actual$certificate$Pass)
 actual$reference_errors<-as.list(errors);write_json(actual,file.path(root,"multinom-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
}
