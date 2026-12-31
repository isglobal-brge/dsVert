# One bounded conditional working solve; this does not certify a GLMM/PQL fit.
# Usage: Rscript test-general-working.R BINARY SCRATCH FAMILY OWNERS DESIGN
args<-commandArgs(TRUE);library(jsonlite)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE)
family<-args[3];owners<-as.integer(args[4]);scenario<-args[5]
stopifnot(family%in%c("binomial","poisson"),owners%in%2:3,scenario%in%c("slope","crossed","incomplete"))
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(5471)
if(scenario=="slope") {A<-rep(0:2,c(34,40,46));B<-integer();structure<-"slope"} else {
 cells<-expand.grid(a=0:2,b=0:1);sizes<-c(20,18,24,16,22,20)
 if(scenario=="incomplete")sizes[2]<-0L
 rows<-rep(seq_len(nrow(cells)),sizes);A<-cells$a[rows];B<-cells$b[rows];structure<-"crossed"
}
n<-length(A);x<-sample(seq(-.9375,.9375,by=.0625),n,TRUE);z<-sample(seq(-.875,.875,by=.125),n,TRUE)
X<-cbind(1,x,z);slope<-(x+z)/2
if(structure=="slope") {
 Z<-do.call(cbind,lapply(0:2,function(a)cbind(as.numeric(A==a),as.numeric(A==a)*slope)))
 Precision<-kronecker(diag(3),matrix(c(8,2,2,12),2))
} else {Z<-cbind(sapply(0:2,function(a)as.numeric(A==a)),sapply(0:1,function(b)as.numeric(B==b)));Precision<-diag(c(rep(8,3),rep(12,2)))}
q<-ncol(Z);beta<-c(1/16,-1/32,1/32);modes<-rep(c(-1,1,0),length.out=q)/16
eta<-as.vector(X%*%beta+Z%*%modes)
y<-if(family=="binomial")rbinom(n,1,plogis(eta)) else pmin(2,rpois(n,exp(eta)))
fixture<-list(X=X,Y=y,Slope=slope,A=A,B=B,ColumnOwners=(0:2)%%owners,Owners=owners,YOwner=owners-1L,AOwner=0L,BOwner=owners-1L,SlopeOwner=1L,Structure=structure,Family=family,Beta=beta,Modes=modes,Precision=Precision)
input<-file.path(root,"input.json");output<-file.path(root,"output.json");write_json(fixture,input,auto_unbox=TRUE,digits=16)
status<-system2(binary,c("-test.run=^TestGeneralWorkingFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_GENERAL_INPUT=",input),paste0("DSVERT_P5_GENERAL_OUTPUT=",output),"GOMEMLIMIT=1400MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(status==0);actual<-fromJSON(output)
mu<-if(family=="binomial")plogis(eta) else exp(eta);w<-if(family=="binomial")mu*(1-mu) else mu
working<-eta+(y-mu)/w;V<-cbind(X,Z);penalty<-matrix(0,ncol(V),ncol(V));penalty[-(1:3),-(1:3)]<-Precision
information<-crossprod(V,w*V)+penalty
reference<-as.vector(solve(information,crossprod(V,w*working)))[1:3]
covariance<-diag(solve(information))[1:3]
errors<-c(working_coefficient=max(abs(actual$working_coefficients-reference)),working_covariance=max(abs(actual$working_covariance_diagonal-covariance)))
stopifnot(all(errors<1e-8),!actual$whole_fit_certificate,!actual$production_release,!actual$released_group_values)
actual$reference_errors<-as.list(errors);actual$reference_method<-"R penalized weighted normal equations at the supplied covariance, beta and modes"
actual$scenario<-scenario;write_json(actual,file.path(root,"working-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Conditional working solve agrees with R; outer GLMM/PQL fitting remains pending.\n")
