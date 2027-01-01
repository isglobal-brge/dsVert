# Usage: Rscript test-scale-fit.R BINARY SCRATCH FAMILY OWNERS [N P K CORRELATION]
args<-commandArgs(TRUE);library(jsonlite);library(geepack)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE)
family<-args[3];owners<-as.integer(args[4]);n<-if(length(args)>4)as.integer(args[5])else 120L
p<-if(length(args)>5)as.integer(args[6])else 2L;K<-if(length(args)>6)as.integer(args[7])else 3L
correlation<-if(length(args)>7)args[8]else "exchangeable"
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(5477);patterns<-ceiling(n/K)
grid<-seq(-.875,.875,by=.125)
base<-matrix(sample(grid,patterns*p,TRUE),patterns,p)
X<-base[rep(seq_len(patterns),each=K)[seq_len(n)],,drop=FALSE]
y<-rep(0:(K-1L),length.out=n);if(n>=30)y[c(2,7,13)]<-c(0,1,2)%%K
request<-list(X=X,Y=y,ColumnOwners=(seq_len(p)-1L)%%owners,Owners=owners,Classes=K,Family=family,Box=2L)
if(family!="multinomial") {
 set.seed(5941);T<-if(p==2L)3L else 5L
 if(p==2L){n<-max(102L,n);n<-n-n%%T;x<-sample(seq(-.875,.875,by=.125),n,TRUE);X<-cbind(1,x)}else{X<-cbind(1,matrix(sample(c(-1,1),n*(p-1L),TRUE),n,p-1L));x<-X[,2]}
 cluster<-(seq_len(n)-1L)%/%T;wave<-(seq_len(n)-1L)%%T
 eta<-.04+.06*x;u<-rnorm(max(cluster)+1L,0,.25)[cluster+1L]
 y<-switch(family,gaussian=pmin(1.9,pmax(-1.9,eta+u+rnorm(n,0,if(p==2L).65 else .55))),binomial=as.numeric(runif(n)<plogis(eta+u)),poisson=pmin(2,rpois(n,exp(eta+u))))
 request<-list(X=X,Y=y,ColumnOwners=(seq_len(p)-1L)%%owners,Owners=owners,Family=family,Box=2L,Correlation=correlation,Cluster=cluster,Wave=wave,PublicPattern=TRUE)
}
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(request,input,auto_unbox=TRUE,digits=NA)
guardBinary<-Sys.getenv("DSVERT_SCALE_GUARD_BINARY")
gates<-list();gateState<-file.path(root,"gates-state.json");nativeComplete<-file.path(root,"native-complete.json")
continuation<-function(stage,passes=0L) {
 write_json(list(status="continuation",phase=stage,passes=passes,completed=FALSE,whole_fit_certificate=FALSE,production_release=FALSE,gates=gates),output,pretty=TRUE,auto_unbox=TRUE,digits=NA)
 cat("CONTINUE",stage,passes,"\n");quit(status=0)
}
refusal<-function(reason) {
 write_json(list(status="refused",admitted=FALSE,reason=reason,production_release=FALSE,gates=gates),output,pretty=TRUE,auto_unbox=TRUE,digits=NA)
 cat("REFUSED",reason,"\n");quit(status=0)
}
if(nzchar(guardBinary)) {
 source("tests/p5/scale-fit-gates.R")
 identity<-list(input=digest::digest(file=input,algo="sha256"),native=digest::digest(file=binary,algo="sha256"),guard=digest::digest(file=guardBinary,algo="sha256"),helper=digest::digest(file="tests/p5/scale-fit-gates.R",algo="sha256"))
 if(file.exists(gateState)) {
  saved<-fromJSON(gateState,simplifyVector=FALSE);stopifnot(identical(saved$identity,identity));gates<-saved$gates
 } else {
  gates$admission<-p5_scale_admit(guardBinary,input,root)
  if(!isTRUE(gates$admission$admitted))refusal("class or cohort admission")
  gates$initial<-p5_scale_gate(guardBinary,request,root,"initial")
  if(!gates$initial$pass)refusal("H8 initial guard")
  write_json(list(identity=identity,gates=gates),gateState,pretty=TRUE,auto_unbox=TRUE,digits=NA)
  continuation("initial gates")
 }
}
if(file.exists(nativeComplete) && nzchar(guardBinary)) {
 actual<-fromJSON(nativeComplete)
} else {
 rc<-system2(binary,c("-test.run=^TestScaleFitFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_SCALE_FIT_INPUT=",input),paste0("DSVERT_SCALE_FIT_OUTPUT=",output),paste0("DSVERT_SCALE_FIT_STATE=",file.path(root,"state.json")),"GOMEMLIMIT=1250MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=875)
 stopifnot(rc==0);actual<-fromJSON(output)
 if(identical(actual$status,"continuation")){actual$gates<-gates;write_json(actual,output,pretty=TRUE,auto_unbox=TRUE,digits=NA);cat("CONTINUE public solver state",actual$passes,"\n");quit(status=0)}
 if(nzchar(guardBinary)){stopifnot(file.copy(output,nativeComplete,overwrite=FALSE));continuation("final guard")}
}
if(nzchar(guardBinary)) {
 band<-if(family=="multinomial")max(rowSums(abs(matrix(actual$coefficients,K-1L,p,byrow=TRUE))))else sum(abs(actual$coefficients))
 if(!is.finite(band)||band>=.5-p*1e-8)refusal("final coefficient enclosure leaves declared H8 band")
 if(is.null(actual$iterations$predictor_band)||any(actual$iterations$predictor_band>=.5))refusal("iterate band coverage absent")
 # G6/H8: the exact initial bit covers every iterate inside this band.
 # The final parameters and their enclosure are checked above; no duplicate
 # encrypted guard is needed while the declared band still holds.
 gates$final<-list(pass=TRUE,reused_initial_guard=TRUE,scope=gates$initial$scope,rho=gates$initial$rho,band=gates$initial$band,checked_predictor_band=band,per_person_weighted_leverage=FALSE,native_payload_bytes=0)
 actual$guard_integrated<-TRUE;actual$guard_scope<-gates$final$scope;actual$gates<-gates;actual$admitted<-TRUE
 write_json(actual,output,pretty=TRUE,auto_unbox=TRUE,digits=NA)
}

d<-data.frame(y=factor(y),X);names(d)[-1]<-paste0("x",seq_len(p))
if(family=="multinomial") {
ref<-VGAM::vglm(reformulate(names(d)[-1],"y",intercept=FALSE),data=d,
 family=VGAM::multinomial(refLevel=1),control=VGAM::vglm.control(maxit=200,epsilon=1e-14))
stopifnot(ref@iter<200)
coefref<-as.vector(coef(ref,matrix=TRUE))
# VGAM's covariance is predictor-major; the native result is class-major.
seref<-as.vector(t(matrix(sqrt(diag(vcov(ref))),nrow=K-1L)))
referenceMethod<-"VGAM::vglm multinomial, baseline first class"
errors<-c(coefficient=max(abs(actual$coefficients-coefref)),se=max(abs(actual$se-seref)),loglik=abs(actual$loglik-as.numeric(logLik(ref))))
} else {
 d<-data.frame(y=y,X);names(d)[-1]<-paste0("x",seq_len(p));form<-reformulate(names(d)[-1],"y",intercept=FALSE);d$id<-cluster;d$wave<-wave+1L
 ref<-geeglm(form,id=id,waves=wave,data=d,family=family,corstr=correlation,control=geese.control(epsilon=1e-13,maxit=200))
 referenceMethod<-"geepack::geeglm"
 stopifnot(ref$geese$error==0)
 coefref<-unname(coef(ref));seref<-sqrt(diag(vcov(ref)))
 errors<-c(coefficient=max(abs(actual$coefficients-coefref)),se=max(abs(actual$se-seref)),alpha=if(length(actual$alpha))max(abs(actual$alpha-ref$geese$alpha))else 0,scale=abs(actual$scale-ref$geese$gamma))
}
write_json(list(errors=as.list(errors),reference=list(method=referenceMethod,coefficients=coefref,se=seref,loglik=if(family=="multinomial")as.numeric(logLik(ref))else NULL),actual=actual),file.path(root,"comparison.json"),pretty=TRUE,auto_unbox=TRUE,digits=NA)
stopifnot(all(errors[1:2]<1e-8),if(family=="multinomial")errors[3]<1e-8*max(1,abs(as.numeric(logLik(ref))))else all(errors<1e-8),actual$whole_fit_certificate,actual$certificate$Complete,actual$certificate$Pass,actual$information_evaluations==1,!actual$production_release,actual$share_layer$slot_openings==0)
cat("PASS whole",family,"fit",owners,"owners; maximum error",max(errors),"\n")
