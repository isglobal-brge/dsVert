# Conditional nonlinear GEE equations, public cluster/wave structure.
# Usage: Rscript test-general-gee.R BINARY SCRATCH FAMILY OWNERS CORRELATION
args<-commandArgs(TRUE);library(jsonlite);library(geepack)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE);family<-args[3];owners<-as.integer(args[4]);correlation<-args[5]
stopifnot(family%in%c("binomial","poisson"),owners%in%2:3,correlation%in%c("exchangeable","ar1","unstructured"))
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(5483);n<-120L;cluster<-rep(0:39,each=3);wave<-rep(0:2,40)
X<-cbind(1,sample(seq(-.9375,.9375,by=.0625),n,TRUE),sample(seq(-.875,.875,by=.125),n,TRUE));beta<-c(1/16,-1/32,1/32)
eta<-drop(X%*%beta);y<-if(family=="binomial")rbinom(n,1,plogis(eta)) else pmin(2,rpois(n,exp(eta)))
R<-switch(correlation,exchangeable=matrix(.2,3,3)+diag(.8,3),ar1=outer(0:2,0:2,function(a,b).3^abs(a-b)),unstructured=matrix(c(1,.125,.25,.125,1,.375,.25,.375,1),3))
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(list(X=X,Y=y,Beta=beta,Cluster=cluster,Wave=wave,ColumnOwners=(0:2)%%owners,Owners=owners,Family=family,Correlation=correlation,R=R),input,auto_unbox=TRUE,digits=16)
rc<-system2(binary,c("-test.run=^TestGeneralGEEFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_GENERAL_GEE_INPUT=",input),paste0("DSVERT_P5_GENERAL_GEE_OUTPUT=",output),"GOMEMLIMIT=1400MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(rc==0);actual<-fromJSON(output)
mu<-if(family=="binomial")plogis(eta) else exp(eta);w<-if(family=="binomial")mu*(1-mu) else mu
xt<-sqrt(w)*X;rt<-(y-mu)/sqrt(w);score<-numeric(3);bread<-meat<-matrix(0,3,3);pairs<-matrix(0,3,3)
for(rows in split(seq_len(n),cluster)) {
 inverse<-solve(R[wave[rows]+1L,wave[rows]+1L]);u<-drop(crossprod(xt[rows,],inverse%*%rt[rows]))
 score<-score+u;bread<-bread+crossprod(xt[rows,],inverse%*%xt[rows,]);meat<-meat+tcrossprod(u);pairs<-pairs+tcrossprod(rt[rows])
}
errors<-c(score=max(abs(actual$score-score)),bread=max(abs(actual$bread-as.vector(t(bread)))),meat=max(abs(actual$meat-as.vector(t(meat)))),pearson_pairs=max(abs(actual$pearson_pairs-as.vector(t(pairs)))),pearson_square=abs(actual$pearson_square-sum(rt^2)))
stopifnot(all(errors<1e-8),!actual$whole_fit_certificate,!actual$production_release,!actual$released_cluster_values,actual$public_structure)
actual$reference_errors<-as.list(errors);actual$reference_method<-"R canonical GEE equations and cluster sandwich at the supplied beta and working correlation"
write_json(actual,file.path(root,"gee-equation-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
