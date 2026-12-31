# Fixed synthetic Gaussian crossed REML fit; no endpoint registration.
args<-commandArgs(TRUE)
library(jsonlite);library(lme4)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE);owners<-as.integer(args[3])
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
d<-expand.grid(r=1:12,a=0:3,b=0:2)
d$x<-rep(c(-2,2),length.out=nrow(d));d$y<-2+d$x/2+c(-3,-1,1,3)[d$a+1]+c(-2,0,2)[d$b+1]+rep(c(-1,-1,1,1),length.out=nrow(d))
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(list(X=d$x,Y=d$y,A=d$a,B=d$b,Owners=owners),input,auto_unbox=TRUE)
status<-system2(binary,c("-test.run=^TestCrossedFitFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_CROSSED_INPUT=",input),paste0("DSVERT_P5_CROSSED_OUTPUT=",output)),
 stdout=file.path(root,"crossed.log"),stderr=file.path(root,"crossed.err"),timeout=880)
stopifnot(status==0);actual<-fromJSON(output)
d$a<-factor(d$a);d$b<-factor(d$b)
reference<-lmer(y~x+(1|a)+(1|b),d,REML=TRUE,
 control=lmerControl(optimizer="bobyqa",optCtrl=list(rhoend=1e-12)))
raw<-c(coefficient=max(abs(actual$coefficients-fixef(reference))),
 variance=max(abs(actual$variance_components-as.data.frame(VarCorr(reference))$vcov)),
 se=max(abs(actual$se-sqrt(diag(vcov(reference))))),loglik=abs(actual$loglik-as.numeric(logLik(reference))))
# Independently refine lmer's own REML deviance, starting at its own estimate.
dev<-update(reference,devFunOnly=TRUE);theta<-getME(reference,"theta")
control<-list(eps=.01,d=.1,zero.tol=1,r=5)
for(i in 1:4) {
 gradient<-numDeriv::grad(dev,theta,method.args=control)
 hessian<-numDeriv::hessian(dev,theta,method.args=control)
 step<-solve(hessian,gradient);theta<-theta-step
 stopifnot(all(theta>0),all(is.finite(theta)))
}
objective<-dev(theta);env<-environment(dev)
sigma2<-(env$pp$sqrL(1)+env$resp$wrss())/(nrow(d)-2)
beta<-env$pp$beta(1);se<-sqrt(diag(sigma2*tcrossprod(solve(env$pp$RX()))))
ref<-list(beta=beta,variance=c(theta^2*sigma2,sigma2),se=se,loglik=-objective/2)
errors<-c(coefficient=max(abs(actual$coefficients-ref$beta)),variance=max(abs(actual$variance_components-ref$variance)),se=max(abs(actual$se-ref$se)),loglik=abs(actual$loglik-ref$loglik))
write_json(list(reference=ref,errors=as.list(errors),raw_lmer_errors=as.list(raw),last_step=step),file.path(root,"reference.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
stopifnot(all(errors[1:3]<1e-8),errors[4]<1e-8*max(1,abs(ref$loglik)),max(abs(step))<1e-8,
 actual$certificate$Complete,actual$certificate$Pass,actual$whole_fit_certificate,!actual$production_release)
actual$reference_errors<-as.list(errors);actual$unrefined_lmer_errors<-as.list(raw)
actual$reference_method<-"lmer REML deviance; Richardson gradient/Hessian refinement from lmer's estimate"
write_json(actual,file.path(root,"crossed-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Crossed Gaussian REML fit and certificate match refined lmer.\n")
