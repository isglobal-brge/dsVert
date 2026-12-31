# Usage: Rscript tests/p5/test-pql-general.R BINARY SCRATCH OWNERS
args<-commandArgs(TRUE)
library(jsonlite);library(MASS);library(nlme)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE);owners<-as.integer(args[3])
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
counts<-c(24,28,32,36);success<-rbind(c(9,10),c(12,13),c(17,18),c(21,22))
d<-do.call(rbind,lapply(1:4,function(j)do.call(rbind,lapply(1:2,function(h)data.frame(g=j-1,x=c(-1,1)[h],y=c(rep(1,success[j,h]),rep(0,counts[j]-success[j,h])))))))
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(list(X=d$x,Y=d$y,Group=d$g,Owners=owners),input,auto_unbox=TRUE)
status<-system2(binary,c("-test.run=^TestPQLGeneralFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_PQL_GENERAL_INPUT=",input),paste0("DSVERT_P5_PQL_GENERAL_OUTPUT=",output)),stdout=file.path(root,"pql.log"),stderr=file.path(root,"pql.err"),timeout=880)
stopifnot(status==0);actual<-fromJSON(output);d$g<-factor(d$g)
raw_reference<-glmmPQL(y~x,~1|g,binomial(),d,verbose=FALSE,control=lmeControl(msTol=1e-12,tolerance=1e-12,msMaxIter=200,niterEM=1000))
# Refine each glmmPQL working ML fit independently from nlme's own estimate.
# Grouped Woodbury solves evaluate the same Gaussian likelihood; no protected
# coefficient, fitted value, stopping choice or variance is used by this code.
pql_refined_lme <- function(fixed,random,data,...) {
 fit<-nlme::lme(fixed=fixed,random=random,data=data,...)
 X<-model.matrix(fixed,data);z<-model.response(model.frame(fixed,data));w<-1/data$invwt
 group<-as.integer(factor(data$g));W<-as.vector(rowsum(w,group));n<-length(z)
 solveV<-function(v,tau) {
  v<-as.matrix(v);wv<-w*v
  sums<-rowsum(wv,group)
  wv-w*(tau*sums/(1+tau*W))[group,,drop=FALSE]
 }
 profile<-function(tau) {
  A<-crossprod(X,solveV(X,tau));beta<-as.vector(solve(A,crossprod(X,solveV(z,tau))))
  residual<-z-as.vector(X%*%beta);vr<-as.vector(solveV(residual,tau));sse<-sum(residual*vr)
  score<-sum(W/(1+tau*W))-n*sum(rowsum(vr,group)^2)/sse
  list(score=score,beta=beta,sigma2=sse/n,A=A,mode=tau*as.vector(rowsum(vr,group)))
 }
 initial<-exp(2*as.numeric(coef(fit$modelStruct$reStruct[[1]])))
 lower<-initial/2;upper<-initial*2
 for(i in 1:20) {
  if(profile(lower)$score<0&&profile(upper)$score>0)break
  lower<-lower/2;upper<-upper*2
 }
 stopifnot(profile(lower)$score<0,profile(upper)$score>0)
 tau<-uniroot(function(x)profile(x)$score,c(lower,upper),tol=1e-14)$root
 p<-profile(tau);stopifnot(abs(p$score)<1e-8)
 fit$coefficients$fixed[]<-p$beta
 fit$coefficients$random[[1]][,1]<-p$mode
 fit$fitted[,1]<-as.vector(X%*%p$beta);fit$fitted[,2]<-fit$fitted[,1]+p$mode[group]
 fit$residuals[,1]<-z-fit$fitted[,1];fit$residuals[,2]<-z-fit$fitted[,2]
 fit$sigma<-sqrt(p$sigma2);fit$varFix<-p$sigma2*solve(p$A)
 coef(fit$modelStruct$reStruct[[1]])<-log(sqrt(tau))
 fit
}
pql_refined_reference <- MASS::glmmPQL
pql_reference_environment<-new.env(parent=environment(MASS::glmmPQL))
pql_reference_environment$pql_refined_lme<-pql_refined_lme
pql_body<-paste(deparse(body(pql_refined_reference)),collapse="\n")
stopifnot(length(gregexpr("nlme::lme",pql_body,fixed=TRUE)[[1]])==1L)
body(pql_refined_reference)<-parse(text=gsub("nlme::lme","pql_refined_lme",pql_body,fixed=TRUE))[[1]]
environment(pql_refined_reference)<-pql_reference_environment

reference<-pql_refined_reference(y~x,~1|g,binomial(),d,verbose=FALSE,control=lmeControl(msTol=1e-12,tolerance=1e-12,msMaxIter=200,niterEM=1000))
compare<-function(reference)c(coefficient=max(abs(actual$coefficients-fixef(reference))),variance=max(abs(actual$variance_components-c(as.numeric(pdMatrix(reference$modelStruct$reStruct[[1]]))*reference$sigma^2,reference$sigma^2))),se=max(abs(actual$se-summary(reference)$tTable[,"Std.Error"])))
raw_errors<-compare(raw_reference);errors<-compare(reference)
write_json(list(reference=unname(fixef(reference)),errors=as.list(errors),unrefined_glmmPQL_errors=as.list(raw_errors),variance=as.numeric(VarCorr(reference)[,"Variance"])),file.path(root,"reference.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
stopifnot(all(errors<1e-8),actual$certificate$Complete,actual$certificate$Pass,!actual$production_release)
actual$reference_errors<-as.list(errors);actual$unrefined_glmmPQL_errors<-as.list(raw_errors);actual$reference_method<-"glmmPQL with independent Woodbury profile-root refinement of each nlme ML working fit";write_json(actual,file.path(root,"pql-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
