# Usage: Rscript tests/p5/protected-guard-suite.R OUTPUT N FIRST COUNT [REPS=200]
# FIRST is a one-based design index in the unchanged p/family/replicate order.
# Generate only one bounded batch on disk. Earlier draws are replayed exactly.
args<-commandArgs(TRUE);library(jsonlite);source("tests/p5/protected-guard.R")
output<-args[1];n<-as.integer(args[2]);first<-as.integer(strsplit(args[3],",",fixed=TRUE)[[1]]);count<-as.integer(args[4])
reps<-if(length(args)>4)as.integer(args[5]) else 200L
indices<-if(length(first)==1L)seq.int(first,length.out=count) else first
stopifnot(n%in%c(300L,1000L,10000L),all(indices>=1),count==length(indices),max(indices)<=21*reps)
set.seed(20261231+n);designs<-p5_guard_designs()
generate<-function() {
out<-list();index<-0L
for(p in c(5L,10L,20L))for(kind in names(designs))for(rep in seq_len(reps)) {
 x<-designs[[kind]](n,p);index<-index+1L
 if(index%in%indices) {
  request<-p5_protected_request(p5_split_columns(x,2),paste(n,p,kind,rep,sep="/"))
  out[[length(out)+1L]]<-request
 }

 if(index==max(indices))return(out)
}
}
out<-generate()
stopifnot(length(out)==count)
write_json(out,output,auto_unbox=TRUE,digits=16)
