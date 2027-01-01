# Plain-R false-refusal measurement, using the exact layer-one generators.
# This is a numerical design study, not encrypted protocol cost evidence.
# Usage: Rscript tests/p5/joint-guard-refusals.R OUTPUT OWNERS N [REPS=200]
args <- commandArgs(TRUE); library(jsonlite)
output <- args[1]; owners <- as.integer(args[2]); n <- as.integer(args[3])
reps <- if(length(args)>3L)as.integer(args[4]) else 200L
stopifnot(owners%in%2:3,n%in%c(300L,1000L,10000L),reps>0)
source("tests/p5/joint-guard-reference.R")
designs <- p5_guard_designs(); rows <- list()
# Match layer one's family/size grid and draws, splitting its total predictor
# columns across the owners. rho=4 also records the specified band penalty.
set.seed(20261231+n)
for(p in c(5L,10L,20L))for(kind in names(designs)) {
  records <- list()
  for(r in seq_len(reps)) {
    x <- designs[[kind]](n,p); parts <- p5_split_columns(x,owners)
    base <- p5_joint_guard(parts)$reference
    for(rho in c(1,4)) {
      # The same Q, C and a are reused at both declared bands.
      local <- all(rho*base$local_top<.9)
      s <- rho*base$s
      # base$gap contains upward a rounding and the common entry allowance.
      gap <- 1-rho*(1-base$gap-base$rounding_allowance)-base$rounding_allowance
      pass <- local && gap>0 && base$quantized_trace8<gap^8
      exact <- is.finite(base$joint_top)&&rho*base$joint_top<.9
      records[[length(records)+1L]] <- data.frame(rho=rho,local=local,pass=pass,exact=exact,
        G5=local&&s<1&&base$trace8<(1-s)^8)
    }
  }
  values <- do.call(rbind,records)
  for(rho in c(1,4)) {
    v <- values[values$rho==rho,]
    rows[[length(rows)+1L]] <- data.frame(design=kind,n=n,p=p,owners=owners,rho=rho,reps=reps,
      layer_one_refused=sum(!v$local),joint_refused=sum(!v$pass),added_refusals=sum(v$local&!v$pass),
      exact_joint_pass=sum(v$exact),false_refusals=sum(v$exact&!v$pass),
      false_refusal_rate=if(any(v$exact))mean(!v$pass[v$exact]) else NA_real_,
      original_G5_refused=sum(!v$G5),rounding_only_refusals=sum(v$G5&!v$pass),
      unexpected_passes=sum(v$pass&!v$exact))
    stopifnot(!any(v$pass&!v$exact))
  }
  cat("done",owners,"owners n",n,"p",p,kind,"\n")
}
write_json(list(scope="plain R; same seven layer-one design generators; total p split across owners",
  tau=.9,k=3L,reps=reps,results=do.call(rbind,rows)),output,auto_unbox=TRUE,pretty=TRUE,digits=16)
