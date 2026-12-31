# Usage: Rscript tests/p5/test-glmm-fit.R BINARY SCRATCH FAMILY OWNERS [slope]
# Numerical full fit only; no package registration or real-data entry.
args <- commandArgs(TRUE)
stopifnot(length(args) %in% 4:5, length(args)<5L || args[5]=="slope")
library(jsonlite);library(lme4)
binary <- normalizePath(args[1]);root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
family <- args[3];owners <- as.integer(args[4])
stopifnot(family %in% c("binomial","poisson"),owners %in% 2:3)
slope <- length(args)>=5L && args[5]=="slope"
stopifnot(!slope || family=="binomial")
sums <- if(family=="binomial")c(26,30,34,38) else c(52,52,76,76)
y <- unlist(lapply(sums,function(z)if(family=="binomial")c(rep(1,z),rep(0,64-z)) else c(rep(z%/%64,64-z%%64),rep(z%/%64+1,z%%64))))
group <- rep(0:3,each=64)
x <- rep(c(-1,1),length.out=length(y))
if(slope) {
 sums <- c(26,30,35,39)
 y <- unlist(lapply(sums,function(z)c(rep(1,z),rep(0,64-z))))
 y[x<0] <- 1-y[x<0]
}
input <- file.path(root,"input.json");output <- file.path(root,"output.json")
fixture <- list(Y=y,Group=group,Owners=owners,Family=family)
if(slope)fixture$Slope<-x
write_json(fixture,input,auto_unbox=TRUE)
status <- system2(binary,c("-test.run=^TestGLMMFitFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_GLMM_FIT_INPUT=",input),paste0("DSVERT_P5_GLMM_FIT_OUTPUT=",output),
       paste0("GOMAXPROCS=",Sys.getenv("GOMAXPROCS","1")),"GOMEMLIMIT=1400MiB"),
 stdout=file.path(root,"glmm.log"),stderr=file.path(root,"glmm.err"),timeout=880)
if(status!=0 && (status==124 || any(grepl("timed out",readLines(file.path(root,"glmm.err"),warn=FALSE)))))
 cat("P5_CENSORED_TIME: full Laplace fixture reached its deadline.\n")
stopifnot(status==0);actual <- fromJSON(output)
d <- data.frame(y=y,x=x,g=factor(group))
control <- glmerControl(tolPwrss=1e-12,optimizer="bobyqa",optCtrl=list(rhoend=1e-12))
reference <- glmer(if(slope)y~0+x+(0+x|g) else y~1+(1|g),d,family=family,nAGQ=1,control=control)
raw_errors <- c(coefficient=max(abs(actual$coefficients-fixef(reference))),
 variance=max(abs(actual$variance_components-as.data.frame(VarCorr(reference))$vcov)),
 se=max(abs(actual$se-sqrt(diag(vcov(reference))))),
 loglik=abs(actual$loglik-as.numeric(logLik(reference))))
# lme4's convergence documentation recommends Richardson derivatives of the
# glmer deviance. The reference starts only from glmer's own estimate; it does
# not use the protected fit to select a start, derivative step, or refinement.
devfun <- update(reference,devFunOnly=TRUE)
pars <- unlist(getME(reference,c("theta","fixef")),use.names=FALSE)
derivative_args <- list(eps=.01,d=.1,zero.tol=1,r=4)
for(i in 1:3) {
 gradient <- numDeriv::grad(devfun,pars,method.args=derivative_args)
 hessian <- numDeriv::hessian(devfun,pars,method.args=derivative_args)
 step <- solve(hessian,gradient)
 pars <- pars-step
 stopifnot(pars[1]>0,all(is.finite(pars)))
}
gradient <- numDeriv::grad(devfun,pars,method.args=derivative_args)
hessian <- numDeriv::hessian(devfun,pars,method.args=derivative_args)
stopifnot(max(abs(step))<1e-8,max(abs(gradient))<1e-6)
covariance <- 2*solve(hessian)
ref <- list(beta=pars[2],variance=pars[1]^2,se=sqrt(covariance[2,2]),
 variance_component_se=2*pars[1]*sqrt(covariance[1,1]),loglik=-devfun(pars)/2)
errors <- c(coefficient=max(abs(actual$coefficients-ref$beta)),
 variance=max(abs(actual$variance_components-ref$variance)),
 se=max(abs(actual$se-ref$se)),
 variance_component_se=max(abs(actual$variance_component_se-ref$variance_component_se)),
 loglik=abs(actual$loglik-ref$loglik))
write_json(list(errors=as.list(errors),unrefined_glmer_errors=as.list(raw_errors),reference=ref,
 method="glmer nAGQ=1 deviance; three Richardson Newton refinements; Richardson covariance",
 derivative_args=derivative_args,gradient=gradient),file.path(root,"reference.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
stopifnot(all(errors[1:4]<1e-8),errors[5]<1e-8*max(1,abs(ref$loglik)),
 actual$certificate$Complete,actual$certificate$Pass,actual$whole_fit_certificate,
 !actual$production_release,!actual$released_group_values)
actual$reference_errors <- as.list(errors)
actual$unrefined_glmer_errors <- as.list(raw_errors)
actual$reference_method <- "glmer nAGQ=1 deviance; Richardson gradient/Hessian refinement"
write_json(actual,file.path(root,"glmm-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Full Laplace fit matches the refined glmer(nAGQ=1) deviance reference, including fitted variance and SE.\n")
