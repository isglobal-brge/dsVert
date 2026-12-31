# Usage: Rscript tests/p5/test-mixed-design.R BINARY SCRATCH OWNERS slope|crossed|unbalanced [refuse]
# Independent lmer reference; numeric/factor columns at several owners.
args <- commandArgs(TRUE)
stopifnot(length(args) %in% 4:5,length(args)<5L||args[5]=="refuse")
library(jsonlite);library(lme4)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE)
owners<-as.integer(args[3]);scenario<-args[4]
stopifnot(owners %in% 2:3,scenario %in% c("slope","crossed","unbalanced"))
structure<-if(scenario=="slope")"slope" else "crossed"
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(7301)
if(structure=="slope") {
 d<-data.frame(a=rep(0:3,c(48,56,64,72)))
} else {
 cells<-expand.grid(a=0:3,b=0:2)
 if(scenario=="crossed")cells<-cells[!(cells$a==3&cells$b==2),]
 d<-cells[rep(seq_len(nrow(cells)),16+2*(seq_len(nrow(cells))%%5)),]
}
n<-nrow(d)
d$x<-sample(-8:8,n,TRUE)/8
d$z<-sample(-10:10,n,TRUE)/8
d$f<-factor(rep(c("a","b","c"),length.out=n))
X<-model.matrix(~x+z+f,d)
d$y<-as.vector(X%*%c(.5,.3,-.2,.15,-.1))+
 c(-.8,-.25,.3,.85)[d$a+1]+round(rnorm(n,sd=.3)*16)/16
if(structure=="slope")d$y<-d$y+c(-.35,.2,-.15,.5)[d$a+1]*d$x
if(structure=="crossed")d$y<-d$y+c(-.6,.1,.7)[d$b+1]
# Dyadic synthetic data make the exact binary64 input contract transparent.
d$y<-round(d$y*256)/256
if(length(args)==5L) {
 # An ordinary insufficient-size Gaussian subset must stop before moments.
 keep<-d$a!=0|seq_len(n)==which(d$a==0)[1]
 d<-d[keep,];X<-X[keep,,drop=FALSE]
}
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
fixture<-list(X=unname(X),Y=d$y,A=d$a,Owners=owners,Structure=structure,
 ColumnOwners=(seq_len(ncol(X))-1L)%%owners,YOwner=owners-1L,
 AOwner=owners-1L,BOwner=0L,SlopeOwner=1L,Slope=d$x)
if(structure=="crossed")fixture$B<-d$b
write_json(fixture,input,auto_unbox=TRUE,digits=17)
status<-system2(binary,c("-test.run=^TestMixedDesignFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_MIXED_INPUT=",input),paste0("DSVERT_P5_MIXED_OUTPUT=",output)),
 stdout=file.path(root,"mixed.log"),stderr=file.path(root,"mixed.err"),timeout=880)
if(length(args)==5L) {
 stopifnot(status!=0,!file.exists(output),any(grepl("below subset admission",readLines(file.path(root,"mixed.log")))))
 write_json(list(refused=TRUE,production_release=FALSE,owners=owners,scenario=scenario),file.path(root,"refusal.json"),auto_unbox=TRUE)
 quit(status=0)
}
stopifnot(status==0);actual<-fromJSON(output)
d$a<-factor(d$a);if(structure=="crossed")d$b<-factor(d$b)
formula<-if(structure=="slope")y~x+z+f+(1+x|a) else y~x+z+f+(1|a)+(1|b)
reference<-lmer(formula,d,REML=TRUE,
 control=lmerControl(optimizer="bobyqa",optCtrl=list(rhoend=1e-12)))
variances<-function(fit) {
 v<-as.data.frame(VarCorr(fit))$vcov
 if(structure=="slope")v[c(1,2,3,4)] else v
}
raw<-c(coefficient=max(abs(actual$coefficients-fixef(reference))),
 variance=max(abs(actual$variance_components-variances(reference))),
 se=max(abs(actual$se-sqrt(diag(vcov(reference))))),
 loglik=abs(actual$loglik-as.numeric(logLik(reference))))
dev<-update(reference,devFunOnly=TRUE);theta<-getME(reference,"theta")
control<-list(eps=.01,d=.1,zero.tol=1,r=5)
for(i in 1:4) {
 gradient<-numDeriv::grad(dev,theta,method.args=control)
 hessian<-numDeriv::hessian(dev,theta,method.args=control)
 step<-solve(hessian,gradient);theta<-theta-step
 stopifnot(all(is.finite(theta)),all(theta[if(structure=="slope")c(1,3) else 1:2]>0))
}
objective<-dev(theta);env<-environment(dev)
sigma2<-(env$pp$sqrL(1)+env$resp$wrss())/(n-ncol(X))
beta<-env$pp$beta(1);se<-sqrt(diag(sigma2*tcrossprod(solve(env$pp$RX()))))
variance<-if(structure=="slope")c(theta[1]^2,theta[2]^2+theta[3]^2,theta[1]*theta[2],1)*sigma2 else c(theta^2,1)*sigma2
ref<-list(beta=beta,variance=unname(variance),se=se,loglik=-objective/2)
errors<-c(coefficient=max(abs(actual$coefficients-ref$beta)),variance=max(abs(actual$variance_components-ref$variance)),
 se=max(abs(actual$se-ref$se)),loglik=abs(actual$loglik-ref$loglik))
write_json(list(reference=ref,errors=as.list(errors),raw_lmer_errors=as.list(raw),last_step=step),
 file.path(root,"reference.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
stopifnot(all(errors[1:3]<1e-8),errors[4]<1e-8*max(1,abs(ref$loglik)),max(abs(step))<1e-8,
 actual$certificate$Complete,actual$certificate$Pass,actual$whole_fit_certificate,!actual$production_release)
actual$reference_errors<-as.list(errors);actual$unrefined_lmer_errors<-as.list(raw)
actual$reference_method<-"lmer REML deviance; Richardson gradient/Hessian refinement from lmer's estimate"
actual$scenario<-scenario
actual$reference_versions<-list(R=as.character(getRversion()),lme4=as.character(packageVersion("lme4")),numDeriv=as.character(packageVersion("numDeriv")))
write_json(actual,file.path(root,"mixed-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("General Gaussian design matches independently refined lmer and its interval certificate.\n")
