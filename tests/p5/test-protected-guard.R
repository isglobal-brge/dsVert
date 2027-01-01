# Usage: Rscript tests/p5/test-protected-guard.R OUTPUT N P [fixture] [OWNERS=2]
args<-commandArgs(TRUE);library(jsonlite);source("tests/p5/protected-guard.R")
output<-args[1];n<-as.integer(args[2]);p<-as.integer(args[3]);kind<-if(length(args)>3)args[4] else "ordinary"
owners<-if(length(args)>4)as.integer(args[5]) else 2L;stopifnot(owners%in%2:3)
set.seed(20261231+n)
raw<-matrix(rnorm(n*(p-1)),n,p-1)
widths<-rep(p%/%owners,owners);widths[seq_len(p%%owners)]<-widths[seq_len(p%%owners)]+1L
widths[1]<-widths[1]-1L;assignment<-rep(seq_len(owners),widths)
parts<-lapply(seq_len(owners),function(o)raw[,assignment==o,drop=FALSE])
if(kind %in% c("isolating","two_people","near_isolating","tiny_perturbation")) {
 a<-rnorm(n);delta<-numeric(n);delta[17]<-if(kind=="tiny_perturbation")1e-9 else 1
 if(kind=="two_people")delta[31]<-1
 if(kind=="near_isolating")delta<-delta+rnorm(n,sd=.001)
 parts<-list(cbind(a),cbind(a+delta))
}
if(kind %in% c("duplicate_5pct","duplicate_tiny")) {
 a<-rnorm(n);parts<-list(cbind(a),cbind(a+rnorm(n,sd=if(kind=="duplicate_5pct").05 else 1e-5)))
}
r<-p5_protected_request(parts,kind,rhos=1)
write_json(list(r),output,auto_unbox=TRUE,digits=16)
