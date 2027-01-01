# Usage: Rscript tests/p5/exact-guard-refusals.R OUTPUT OWNERS N [REPS=200]
# This reproduces the numerical experiment, not the encrypted protocol.
args <- commandArgs(TRUE); library(jsonlite)
output <- args[1]; owners <- as.integer(args[2]); n <- as.integer(args[3])
reps <- if(length(args)>3L)as.integer(args[4]) else 200L
stopifnot(owners%in%2:3,n%in%c(300L,1000L,10000L),reps>0)
source("tests/p5/exact-guard-reference.R")
designs <- p5_guard_designs(); rows <- list(); set.seed(20261231+n)
for(p in c(5L,10L,20L))for(kind in names(designs)) {
  records <- list()
  for(rep in seq_len(reps)) {
    x <- designs[[kind]](n,p)
    b <- p5_exact_numeric(p5_exact_prepare(p5_split_columns(x,owners)))
    for(rho in c(1,4)) {
      v <- p5_exact_decision(b,rho)
      records[[length(records)+1L]] <- data.frame(rho=rho,local=v$local,pass=v$pass,exact=v$exact,
        condition=b$condition,rounding=b$condition && v$local && v$exact && !v$pass,
        rho_penalty=b$pooled_top<.9 && !v$exact)
    }
  }
  values <- do.call(rbind,records)
  for(rho in c(1,4)) {
    v <- values[values$rho==rho,]
    rows[[length(rows)+1L]] <- data.frame(design=kind,n=n,p=p,owners=owners,rho=rho,reps=reps,
      layer_one_refused=sum(!v$local),layer_one_false_refusals=sum(v$exact&!v$local),
      joint_refused=sum(!v$pass),added_refusals=sum(v$local&!v$pass),
      exact_joint_pass=sum(v$exact),false_refusals=sum(v$exact&!v$pass),
      false_refusal_rate=if(any(v$exact))mean(!v$pass[v$exact]) else NA_real_,
      condition_refused=sum(!v$condition),condition_false_refusals=sum(v$exact&!v$condition),
      rounding_only_refusals=sum(v$rounding),rho_penalty=sum(v$rho_penalty),
      unexpected_passes=sum(v$pass&!v$exact))
    stopifnot(!any(v$pass&!v$exact))
  }
  cat("done",owners,"owners n",n,"p",p,kind,"\n")
}
write_json(list(scope="plain R only; illustrative delta, no protected arithmetic claim",tau=.9,k=3L,
  delta=2^-12,steps=40L,reps=reps,results=do.call(rbind,rows)),output,
  auto_unbox=TRUE,pretty=TRUE,digits=16)
