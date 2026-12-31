# Private cohort, varying covariates and person-level guard in the same fit.
# Usage: Rscript test-general-multinom.R BINARY SCRATCH OWNERS CLASSES [rare]
args<-commandArgs(TRUE);library(jsonlite);library(nnet)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE);owners<-as.integer(args[3]);K<-as.integer(args[4]);rare<-length(args)>4L
stopifnot(owners%in%2:3,K%in%3:4);dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(5477);patterns<-if(K==3L)36L else 26L;kept<-if(K==3L)34L else 25L;grid<-c(seq(-.9375,-.5,by=.0625),seq(.5,.9375,by=.0625));x<-sample(grid,patterns,TRUE);z<-sample(grid,patterns,TRUE)
X<-cbind(rep(x,each=K),rep(z,each=K));y<-rep(0:(K-1L),patterns);y[c(2,7,13)]<-c(0,1,2)
n<-length(y);eligible<-lapply(seq_len(owners),function(o)as.integer(seq_len(n)<=kept*K|(seq_len(n)-1L)%%owners!=o-1L));keep<-Reduce(`&`,eligible)
if(rare)y[keep]<-rep(0:(K-2L),length.out=sum(keep))
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(list(X=X,Y=y,Eligibility=eligible,ColumnOwners=0:1,Owners=owners,Classes=K),input,auto_unbox=TRUE,digits=16)
status<-system2(binary,c("-test.run=^TestGeneralMultinomialFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_GENERAL_MULTI_INPUT=",input),paste0("DSVERT_P5_GENERAL_MULTI_OUTPUT=",output),"GOMEMLIMIT=1400MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(status==0);actual<-fromJSON(output)
if(rare) {stopifnot(!actual$admitted,is.null(actual$coefficients),is.null(actual$se),is.null(actual$loglik));write_json(actual,file.path(root,"refusal.json"),pretty=TRUE,auto_unbox=TRUE);quit(status=0)}
d<-data.frame(y=factor(y[keep]),x=X[keep,1],z=X[keep,2]);reference<-multinom(y~0+x+z,d,trace=FALSE,Hess=TRUE,maxit=10000,reltol=1e-14,abstol=0)
# Independently refine the same nnet likelihood using R's exact softmax score.
b<-as.vector(t(coef(reference)));pooled<-as.matrix(d[,c("x","z")]);p<-ncol(pooled)
evaluate<-function(b) {
 eta<-pooled%*%t(matrix(b,K-1,p,byrow=TRUE));ex<-exp(cbind(0,eta));pr<-ex/rowSums(ex);yy<-model.matrix(~y-1,d)[,-1,drop=FALSE]
 # Parameter order is class-major.
 score<-as.vector(crossprod(pooled,yy-pr[,-1,drop=FALSE]))
 I<-matrix(0,length(b),length(b));for(c in seq_len(K-1))for(e in seq_len(K-1))I[(c-1)*p+seq_len(p),(e-1)*p+seq_len(p)]<-crossprod(pooled,(pr[,c+1]*((c==e)-pr[,e+1]))*pooled)
 list(score=score,I=I,ll=sum(log(pr[cbind(seq_len(nrow(d)),as.integer(d$y))])))
}
raw<-list(coefficient=max(abs(actual$coefficients-b)),se=max(abs(actual$se-as.vector(t(summary(reference)$standard.errors)))),loglik=abs(actual$loglik-as.numeric(logLik(reference))))
for(i in 1:4) {r<-evaluate(b);b<-b+solve(r$I,r$score)};r<-evaluate(b)
errors<-c(coefficient=max(abs(actual$coefficients-b)),se=max(abs(actual$se-sqrt(diag(solve(r$I))))),loglik=abs(actual$loglik-r$ll))
stopifnot(all(errors[1:2]<1e-8),errors[3]<1e-8*max(1,abs(r$ll)),actual$certificate$Complete,actual$certificate$Pass,actual$whole_fit_certificate,actual$guard_integrated,!actual$M_released,!actual$production_release,all(actual$iterations$guard_pass),all(actual$iterations$guard_released_bits==1))
actual$reference_errors<-as.list(errors);actual$unrefined_multinom_errors<-raw;actual$reference_method<-"nnet::multinom followed by independently initialized R softmax Newton refinement"
write_json(actual,file.path(root,"multinom-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
