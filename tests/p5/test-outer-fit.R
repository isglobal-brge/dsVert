# Usage: Rscript test-outer-fit.R BINARY SCRATCH KIND FAMILY OWNERS STRUCTURE [reference-only]
# Opt-in native numerical fixtures; no endpoint or production admission.
args<-commandArgs(TRUE);library(jsonlite)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE)
kind<-args[3];family<-args[4];owners<-as.integer(args[5]);structure<-args[6]
reference_only<-length(args)==7L;stopifnot(length(args)%in%6:7,if(reference_only)args[7]=="reference-only"else TRUE)
stopifnot(kind%in%c("modes","glmm","pql"),family%in%c("binomial","poisson"),owners%in%2:3,structure%in%c("slope","crossed"))
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
if(structure=="slope") {base<-expand.grid(x=c(-.75,.625),A=0:2);base$B<-0;replicate<-75L;a<-c(-.6,.6,0);b<-c(-.5,-.2,.7);if(family=="poisson"){a<-a/2;b<-b/2};eta<-.025+.04*base$x+a[base$A+1]+b[base$A+1]*base$x} else {base<-expand.grid(x=c(-.75,.625),A=0:1,B=0:1);replicate<-54L;a<-c(-.45,.45);b<-c(-.35,.35);if(family=="poisson"){a<-a/2;b<-b/2};eta<-.025+.04*base$x+a[base$A+1]+b[base$B+1]}
mu<-if(family=="binomial")plogis(eta)else exp(eta)
d<-base[rep(seq_len(nrow(base)),each=replicate),];d$y<-unlist(lapply(mu,function(z){if(family=="binomial"){k<-round(replicate*z);c(rep(1,k),rep(0,replicate-k))}else{k<-round(replicate*z/2);c(rep(2,k),rep(0,replicate-k))}}))
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
fixture<-list(X=cbind(1,d$x),Y=d$y,A=d$A,B=if(structure=="crossed")d$B else integer(),Slope=d$x,ColumnOwners=c(0L,1L),Owners=owners,YOwner=owners-1L,AOwner=0L,BOwner=owners-1L,SlopeOwner=1L,Structure=structure,Family=family,Kind=kind,Repeat=replicate)
if(reference_only){
 expected<-file.path(root,"reference-input.json");write_json(fixture,expected,auto_unbox=TRUE,digits=16)
 hashes<-unname(tools::md5sum(c(input,expected)));unlink(expected);stopifnot(hashes[1]==hashes[2])
}else write_json(fixture,input,auto_unbox=TRUE,digits=16)
test<-switch(kind,modes="OuterModes",glmm="OuterLaplace",pql="OuterPQL")
prefix<-switch(kind,modes="OUTER_MODES",glmm="OUTER_LAPLACE",pql="OUTER_PQL")
if(!reference_only){
rc<-system2(binary,c(paste0("-test.run=^Test",test,"File$"),"-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_",prefix,"_INPUT=",input),paste0("DSVERT_P5_",prefix,"_OUTPUT=",output),"GOMEMLIMIT=1250MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(rc==0)
}else stopifnot(file.exists(output),any(grepl(paste0("^--- PASS: Test",test,"File "),readLines(file.path(root,"native.log")))))
actual<-fromJSON(output)
stopifnot(actual$n==nrow(d),actual$owners==owners,actual$family==family,actual$structure==structure)
if(kind=="modes") {
 stopifnot(actual$conditional_mode_certificate,!actual$whole_fit_certificate,!actual$production_release,!actual$released_group_values)
 write_json(actual,file.path(root,"mode-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
 quit(status=0)
}
d$A<-factor(d$A);d$B<-factor(d$B);d$dummy<-factor(1)
if(kind=="glmm") {
 library(lme4)
 formula<-if(structure=="slope")y~x+(1+x|A) else y~x+(1|A)+(1|B)
 reference<-glmer(formula,d,family=family,nAGQ=1,control=glmerControl(tolPwrss=1e-12,optimizer="bobyqa",optCtrl=list(rhoend=1e-12)))
 rawVar<-as.data.frame(VarCorr(reference))$vcov
 raw_errors<-c(coefficient=max(abs(actual$coefficients-fixef(reference))),variance=max(abs(actual$variance_components-rawVar)),se=max(abs(actual$se-sqrt(diag(vcov(reference))))),loglik=abs(actual$loglik-as.numeric(logLik(reference))))
 devfun<-update(reference,devFunOnly=TRUE);pars<-unlist(getME(reference,c("theta","fixef")),use.names=FALSE);nt<-length(getME(reference,"theta"));np<-length(pars)
 derivative_args<-list(eps=.04,d=.1,zero.tol=1,r=4)
 for(iter in 1:4) {
  gradient<-numDeriv::grad(devfun,pars,method.args=derivative_args)
  H<-numDeriv::hessian(devfun,pars,method.args=derivative_args)
  step<-solve(H,gradient);pars<-pars-step
  stopifnot(all(is.finite(pars)),pars[1]>0,if(structure=="slope")pars[3]>0 else pars[2]>0)
 }
 H<-numDeriv::hessian(devfun,pars,method.args=derivative_args);gradient<-numDeriv::grad(devfun,pars,method.args=derivative_args)
 stopifnot(max(abs(step))<1e-8,max(abs(gradient))<1e-5)
 J<-matrix(0,np,np);J[1:2,(nt+1):np]<-diag(2)
 if(structure=="slope") {
  variance<-c(pars[1]^2,pars[2]^2+pars[3]^2,pars[1]*pars[2])
  J[3,1]<-2*pars[1];J[4,2:3]<-2*pars[2:3];J[5,1:2]<-c(pars[2],pars[1])
 }else{variance<-pars[1:2]^2;J[3,1]<-2*pars[1];J[4,2]<-2*pars[2]}
 covariance<-J%*%(2*solve(H))%*%t(J)
 check_args<-derivative_args;check_args$eps<-.03
 Hcheck<-numDeriv::hessian(devfun,pars,method.args=check_args)
 reference_stability<-max(abs(sqrt(diag(covariance))-sqrt(diag(J%*%(2*solve(Hcheck))%*%t(J)))))
 stopifnot(reference_stability<5e-9);actual$reference_se_stability<-reference_stability
 ref<-list(beta=pars[(nt+1):np],variance=variance,se=sqrt(diag(covariance))[1:2],variance_component_se=sqrt(diag(covariance))[-(1:2)],loglik=-devfun(pars)/2)
 errors<-c(coefficient=max(abs(actual$coefficients-ref$beta)),variance=max(abs(actual$variance_components-ref$variance)),se=max(abs(actual$se-ref$se)),variance_component_se=max(abs(actual$variance_component_se-ref$variance_component_se)),loglik=abs(actual$loglik-ref$loglik))
 actual$unrefined_glmer_errors<-as.list(raw_errors);actual$reference_method<-"glmer nAGQ=1 deviance; independently initialized Richardson gradient/Hessian refinement"
} else {
 library(MASS);library(nlme)
 fixed<-if(structure=="slope")y~x else y~x+offset(0*as.numeric(A))+offset(0*as.numeric(B))
 random<-if(structure=="slope")~1+x|A else list(dummy=pdBlocked(list(pdIdent(~0+A),pdIdent(~0+B))))
 control<-lmeControl(msTol=1e-12,tolerance=1e-12,msMaxIter=200,niterEM=1000)
 raw_reference<-glmmPQL(fixed,random,family,d,verbose=FALSE,control=control)
 history<-list();reference_previous_eta<-NULL;reference_initial_beta<-NULL
 outer_glm<-function(...) {call<-match.call(expand.dots=TRUE);call[[1]]<-quote(stats::glm);call$control<-glm.control(epsilon=1e-14,maxit=100);fit<-eval(call,parent.frame());reference_previous_eta<<-fit$linear.predictors;reference_initial_beta<<-coef(fit);fit}
 outer_lme<-function(fixed,random,data,...) {
  fit<-nlme::lme(fixed=fixed,random=random,data=data,...)
  X<-model.matrix(fixed,data);z<-model.response(model.frame(fixed,data));w<-1/data$invwt;n<-length(z);p<-ncol(X)
  na<-nlevels(data$A);nb<-nlevels(data$B)
  if(structure=="slope") {Z<-do.call(cbind,lapply(levels(data$A),function(a)cbind(as.numeric(data$A==a),as.numeric(data$A==a)*data$x)))} else {Z<-cbind(model.matrix(~0+A,data),model.matrix(~0+B,data))}
  buildG<-function(v)if(structure=="slope")kronecker(diag(na),matrix(c(v[1],v[3],v[3],v[2]),2)) else diag(c(rep(v[1],na),rep(v[2],nb)))
  q<-if(structure=="slope")3L else 2L;basis<-lapply(seq_len(q),function(j){v<-numeric(q);v[j]<-1;buildG(v)})
  profile<-function(v) {
   G<-buildG(v);K<-solve(G)+crossprod(Z,w*Z);Ki<-solve(K)
   solveV<-function(v){v<-as.matrix(v);w*v-(w*Z)%*%(Ki%*%crossprod(Z,w*v))}
   VX<-solveV(X);VZ<-solveV(Z);A<-crossprod(X,VX);ai<-solve(A);beta<-drop(ai%*%crossprod(X,solveV(z)));residual<-z-drop(X%*%beta);u<-drop(solveV(residual));sse<-sum(residual*u);v<-drop(crossprod(Z,u))
   T<-crossprod(Z,VZ);C<-crossprod(X,VZ);Pz<-T-t(C)%*%ai%*%C
   s1<-vapply(basis,function(B)-drop(crossprod(v,B%*%v)),0.0)
   gradient<-vapply(basis,function(B)sum(diag(T%*%B)),0.0)+n*s1/sse
   H<-matrix(0,q,q);for(j in seq_len(q))for(k in seq_len(q))H[j,k]<- -sum(diag(T%*%basis[[j]]%*%T%*%basis[[k]]))+n*(2*drop(crossprod(v,basis[[j]]%*%Pz%*%basis[[k]]%*%v))/sse-s1[j]*s1[k]/sse^2)
   list(gradient=gradient,H=H,beta=beta,sigma2=sse/n,ai=ai,mode=drop(G%*%v),G=G)
  }
  initial<-as.matrix(pdMatrix(fit$modelStruct$reStruct[[1]]));at<-if(structure=="slope")c(initial[1,1],initial[2,2],initial[1,2]) else c(initial[1,1],initial[na+1,na+1])
  for(iter in 1:15) {
   r<-profile(at);step<-solve(r$H,r$gradient)
   while(min(eigen(buildG(at-step),symmetric=TRUE,only.values=TRUE)$values)<=0)step<-step/2
   at<-at-step
   if(max(abs(step))<1e-14)break
  }
  r<-profile(at);stopifnot(max(abs(r$gradient))<1e-7,max(abs(step))<1e-11)
  fit$coefficients$fixed[]<-r$beta
  fit$coefficients$random[[1]][]<-if(structure=="slope")matrix(r$mode,ncol=2,byrow=TRUE) else matrix(r$mode,nrow=1)
  fit$fitted[,1]<-drop(X%*%r$beta);fit$fitted[,2]<-fit$fitted[,1]+drop(Z%*%r$mode)
  fit$residuals[,1]<-z-fit$fitted[,1];fit$residuals[,2]<-z-fit$fitted[,2]
  fit$sigma<-sqrt(r$sigma2);fit$varFix<-r$sigma2*r$ai
  coef(fit$modelStruct$reStruct[[1]])<-if(structure=="slope")coef(pdLogChol(matrix(c(at[1],at[3],at[3],at[2]),2))) else log(sqrt(at))
  eta<-fit$fitted[,2];criterion<-sum((eta-reference_previous_eta)^2)-1e-6*sum(eta^2);reference_previous_eta<<-eta
  history[[length(history)+1L]]<<-list(coefficients=r$beta,variance_components=c(at*r$sigma2,r$sigma2),criterion=criterion)
  fit
 }
 refined<-MASS::glmmPQL;e<-new.env(parent=environment(refined));e$outer_lme<-outer_lme;e$outer_glm<-outer_glm
 body_text<-paste(deparse(body(refined)),collapse="\n");stopifnot(length(gregexpr("nlme::lme",body_text,fixed=TRUE)[[1]])==1L)
 body_text<-gsub("nlme::lme","outer_lme",body_text,fixed=TRUE);body_text<-sub("fit0 <- glm(","fit0 <- outer_glm(",body_text,fixed=TRUE)
 body(refined)<-parse(text=body_text)[[1]];environment(refined)<-e
 reference<-refined(fixed,random,family,d,verbose=FALSE,control=control)
 compare<-function(reference){G<-as.matrix(pdMatrix(reference$modelStruct$reStruct[[1]]));v<-if(structure=="slope")c(G[1,1],G[2,2],G[1,2]) else c(G[1,1],G[nlevels(d$A)+1,nlevels(d$A)+1]);c(coefficient=max(abs(actual$coefficients-fixef(reference))),variance=max(abs(actual$variance_components-c(v*reference$sigma^2,reference$sigma^2))),se=max(abs(actual$se-summary(reference)$tTable[,"Std.Error"])))}
 errors<-compare(reference);raw_errors<-compare(raw_reference)
 native_trace<-fromJSON(output,simplifyVector=FALSE)$iterations;stopifnot(length(native_trace)==length(history))
 sequence_errors<-c(coefficient=0,variance=0,criterion=0)
 for(j in seq_along(history)) {
  a<-native_trace[[j]];b<-history[[j]]
  sequence_errors[1]<-max(sequence_errors[1],abs(unlist(a$coefficients)-b$coefficients))
  sequence_errors[2]<-max(sequence_errors[2],abs(unlist(a$variance_components)-b$variance_components))
  rational<-function(x){
   v<-strsplit(x,"/",fixed=TRUE)[[1]]
   part<-function(z){sign<-if(substr(z,1,1)=="-")-1 else 1;z<-sub("^-","",z);z<-sub("^0+","",z);if(!nchar(z))return(c(0,0));k<-min(16L,nchar(z));c(sign*as.numeric(substr(z,1,k))/10^(k-1),nchar(z)-1)}
   a<-part(v[1]);b<-if(length(v)>1)part(v[2])else c(1,0)
   a[1]/b[1]*10^(a[2]-b[2])
  }
  center<-(rational(a$criterion_lower)+rational(a$criterion_upper))/2
  sequence_errors[3]<-max(sequence_errors[3],abs(center-b$criterion)/max(1,abs(b$criterion)))
  stopifnot(a$stopped==(b$criterion<0))
 }
 actual$initial_reference_error<-max(abs(actual$initial_coefficients-reference_initial_beta))
 stopifnot(all(sequence_errors<1e-8),actual$initial_reference_error<1e-8)
 actual$sequence_reference_errors<-as.list(sequence_errors);actual$unrefined_glmmPQL_errors<-as.list(raw_errors)
 actual$reference_method<-"MASS::glmmPQL; independently refined initial GLM and each nlme ML covariance fit; full finite sequence and stopping comparisons"
 ref<-list(beta=unname(fixef(reference)),variance=as.numeric(VarCorr(reference)[,"Variance"]),se=unname(summary(reference)$tTable[,"Std.Error"]),sequence=history)
}
write_json(list(errors=as.list(errors),raw_errors=as.list(raw_errors),reference=ref),file.path(root,"reference.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
stopifnot(all(errors[names(errors)!="loglik"]<1e-8),if("loglik"%in%names(errors))errors["loglik"]<1e-8*max(1,abs(ref$loglik)) else TRUE,
 actual$certificate$Complete,actual$certificate$Pass,actual$whole_fit_certificate,!actual$production_release,!actual$released_group_values)
actual$reference_errors<-as.list(errors)
write_json(actual,file.path(root,paste0("outer-",kind,"-results.json")),pretty=TRUE,auto_unbox=TRUE,digits=16)
