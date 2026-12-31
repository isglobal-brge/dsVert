# Arbitrary covariate numerical fit with the specified per-iterate row guard.
# Usage: Rscript test-general-cox.R BINARY SCRATCH OWNERS [breslow|efron]
args<-commandArgs(TRUE);library(jsonlite);library(survival)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE);owners<-as.integer(args[3]);ties<-if(length(args)>3)args[4] else "breslow"
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(5479);n<-120L
# Twenty design patterns in each of two strata, with each pattern repeated
# three times. Different statuses retain a small nonzero fitted effect.
base<-matrix(sample(seq(-.9375,.9375,by=.0625),60,TRUE),20,3)
X<-base[rep(1:20,each=3,times=2),];stratum<-rep(0:1,each=60);time<-rep(rep(1:3,20),2);status<-as.integer(time==1);status[2]<-1L;status[64]<-0L
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(list(X=X,Time=time,Status=status,Strata=stratum,ColumnOwners=(0:2)%%owners,Owners=owners,Ties=ties),input,auto_unbox=TRUE,digits=16)
rc<-system2(binary,c("-test.run=^TestGeneralCoxFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_GENERAL_COX_INPUT=",input),paste0("DSVERT_P5_GENERAL_COX_OUTPUT=",output),"GOMEMLIMIT=1400MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(rc==0);actual<-fromJSON(output);d<-data.frame(X,time,status,stratum);names(d)[1:3]<-c("a","b","c")
ref<-coxph(Surv(time,status)~a+b+c+strata(stratum),d,ties=ties,control=coxph.control(eps=1e-13,iter.max=100,toler.chol=1e-14))
errors<-c(coefficient=max(abs(actual$coefficients-coef(ref))),se=max(abs(actual$se-sqrt(diag(vcov(ref))))),loglik=abs(actual$loglik-tail(ref$loglik,1)))
stopifnot(all(errors[1:2]<1e-8),errors[3]<1e-8*max(1,abs(tail(ref$loglik,1))),actual$certificate$Complete,actual$certificate$Pass,actual$whole_fit_certificate,actual$guard_integrated,actual$admitted,!actual$M_released,all(actual$iterations$guard_pass),all(actual$iterations$guard_released_bits==1),!actual$production_release)
actual$reference_errors<-as.list(errors);actual$reference_method<-"survival::coxph, same arbitrary numeric design and tie method"
write_json(actual,file.path(root,"cox-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
