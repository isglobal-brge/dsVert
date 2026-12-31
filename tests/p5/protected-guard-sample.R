# Fixed stratification: first of the original 200 draws, all seven families,
# all nine n/p cells, both rosters. Replay every intervening RNG draw unchanged.
# Usage: Rscript tests/p5/protected-guard-sample.R OUTPUT_DIRECTORY N
args<-commandArgs(TRUE);library(jsonlite);source("tests/p5/protected-guard.R")
root<-args[1];n<-as.integer(args[2]);stopifnot(n%in%c(300L,1000L,10000L))
dir.create(root,recursive=TRUE,showWarnings=FALSE);set.seed(20261231+n)
designs<-p5_guard_designs();records<-list()
for(p in c(5L,10L,20L))for(kind in names(designs))for(rep in seq_len(200L)) {
 x<-designs[[kind]](n,p)
 if(rep==1L)for(owners in 2:3) {
  request<-p5_protected_request(p5_split_columns(x,owners),paste(n,p,kind,rep,sep="/"))
  id<-paste("suite",owners,n,p,kind,rep,sep="-")
  write_json(list(request),file.path(root,paste0(id,".json")),auto_unbox=TRUE,digits=16)
  records[[length(records)+1L]]<-list(id=id,n=n,p=p,owners=owners,family=kind,rep=rep)
 }
}
write_json(records,file.path(root,paste0("manifest-",n,".json")),auto_unbox=TRUE,pretty=TRUE)
