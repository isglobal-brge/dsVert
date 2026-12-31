# Usage: Rscript test-fitted-gee.R BINARY SCRATCH FAMILY OWNERS CORRELATION
args<-commandArgs(TRUE);library(jsonlite);library(geepack)
binary<-normalizePath(args[1]);root<-normalizePath(args[2],mustWork=FALSE)
family<-args[3];owners<-as.integer(args[4]);correlation<-args[5]
stopifnot(family%in%c("binomial","poisson"),owners%in%2:3,correlation%in%c("exchangeable","ar1","unstructured"))
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
set.seed(5941);n<-102L;cluster<-rep(0:33,each=3);wave<-rep(0:2,34)
x<-sample(seq(-.875,.875,by=.125),n,TRUE);X<-cbind(1,x)
eta<-.04+.06*x
# Positive but modest dependence with bounded responses; no reference estimates
# or reference iterates are supplied to the native fit.
u<-rnorm(34,0,.25)[cluster+1L];y<-if(family=="binomial")as.numeric(runif(n)<plogis(eta+u)) else pmin(2,rpois(n,exp(eta+u)))
input<-file.path(root,"input.json");output<-file.path(root,"output.json")
write_json(list(X=X,Y=y,Cluster=cluster,Wave=wave,ColumnOwners=(0:1)%%owners,Owners=owners,Family=family,Correlation=correlation),input,auto_unbox=TRUE,digits=16)
rc<-system2(binary,c("-test.run=^TestFittedGEEFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_P5_FITTED_GEE_INPUT=",input),paste0("DSVERT_P5_FITTED_GEE_OUTPUT=",output),"GOMEMLIMIT=1250MiB"),stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(rc==0);actual<-fromJSON(output)
d<-data.frame(y=y,x=x,id=cluster,wave=wave+1L)
reference<-geeglm(y~x,id=id,waves=wave,data=d,family=family,corstr=correlation,control=geese.control(epsilon=1e-13,maxit=200))
stopifnot(reference$geese$error==0)
errors<-c(coefficient=max(abs(actual$coefficients-coef(reference))),alpha=max(abs(actual$alpha-reference$geese$alpha)),scale=unname(abs(actual$scale-reference$geese$gamma)),se=max(abs(actual$se-sqrt(diag(vcov(reference))))))
write_json(list(errors=as.list(errors),reference=list(coefficients=unname(coef(reference)),alpha=unname(reference$geese$alpha),scale=unname(reference$geese$gamma),se=sqrt(diag(vcov(reference))))),file.path(root,"reference.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
stopifnot(all(errors<1e-8),actual$certificate$Complete,actual$certificate$Pass,actual$whole_fit_certificate,!actual$production_release,!actual$released_cluster_values)
actual$reference_errors<-as.list(errors);actual$reference_method<-"geepack::geeglm; epsilon=1e-13, maxit=200; default fitted scale, robust sandwich"
write_json(actual,file.path(root,"fitted-gee-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
