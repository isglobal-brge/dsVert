# Usage: Rscript tests/p5/protected-guard-fixtures.R OUTPUT [OWNERS=2]
# Named functional refusal constructions only; no three-owner fold.
args<-commandArgs(TRUE);library(jsonlite);source("tests/p5/protected-guard.R")
owners<-if(length(args)>1)as.integer(args[2]) else 2L;stopifnot(owners%in%2:3)
set.seed(20261233);n<-512L;out<-list()
add<-function(name,parts,...) {out[[length(out)+1L]]<<-p5_protected_request(parts,name,...)}
parts<-p5_split_columns(matrix(rnorm(n*6),n),owners)
add("ordinary",parts);add("no_intercept",parts,intercept=FALSE);add("k_five",parts,k=5L)
for(kind in c("isolating","two_people","near_isolating","tiny_perturbation")) {
 a<-rnorm(n);b<-rnorm(n);delta<-numeric(n)
 delta[17]<-if(kind=="tiny_perturbation")1e-9 else 1
 if(kind=="two_people")delta[31]<-1
 if(kind=="near_isolating")delta<-delta+rnorm(n,sd=.001)
 parts<-if(owners==2L)list(cbind(a),cbind(a+delta)) else list(cbind(a),cbind(b),cbind(a+b+delta))
 add(kind,parts)
 stopifnot(all(unlist(tail(out,1)[[1]]$LocalPass)))
}
for(noise in c(.05,1e-5)) {
 a<-rnorm(n);b<-rnorm(n)
 parts<-if(owners==2L)list(cbind(a),cbind(a+rnorm(n,sd=noise))) else list(cbind(a),cbind(b),cbind(a+rnorm(n,sd=noise)))
 add(paste0("duplicate_",noise),parts)
}
write_json(out,args[1],auto_unbox=TRUE,digits=16)
