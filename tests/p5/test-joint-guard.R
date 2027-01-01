# Usage: Rscript tests/p5/test-joint-guard.R BINARY SCRATCH OWNERS
args <- commandArgs(TRUE); library(jsonlite)
binary <- normalizePath(args[1]); root <- normalizePath(args[2],mustWork=FALSE)
owners <- as.integer(args[3]); stopifnot(owners%in%2:3)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
sha <- function(path) { con<-file(path,"rb");on.exit(close(con));paste0(openssl::sha256(con)) }
binary_sha256 <- sha(binary)
source("tests/p5/joint-guard-reference.R")
set.seed(20261231+owners)
fixtures <- list()
add <- function(name,parts,...) {
  fixtures[[name]] <<- p5_joint_guard(parts,name=name,...)
}
n <- 512L; x <- matrix(rnorm(n*6),n)
parts <- p5_split_columns(x,owners)
add("ordinary",parts)
add("without_intercept",parts,intercept=FALSE)
add("handful_five",parts,k=5L)
add("final_band_changed",parts,final_rho=2)
add("final_band_rechecked",parts,rho=2,final_rho=2)
eligible <- lapply(seq_len(owners),function(o)seq_len(n)%%(17L+o)!=0L)
add("private_eligibility",parts,eligible=eligible)
aliased <- parts; aliased[[1]] <- cbind(aliased[[1]],aliased[[1]][,1])
add("exact_local_alias",aliased)
spiked <- parts; spiked[[1]][17,1] <- 1e4
add("local_spike",spiked)

# Only the explicitly requested functional refusal constructions: combining
# different owners' ordinary columns isolates one/two people, with a nearby
# noisy construction and a perturbation below lm's aliasing tolerance.
for(kind in c("isolating","two_people","near_isolating","tiny_perturbation")) {
  a <- rnorm(n); b <- rnorm(n); delta <- numeric(n)
  delta[17] <- if(kind=="tiny_perturbation")1e-9 else 1
  if(kind=="two_people")delta[31]<-1
  if(kind=="near_isolating")delta<-delta+rnorm(n,sd=.001)
  isolated <- if(owners==2L)list(cbind(a),cbind(a+delta)) else list(cbind(a),cbind(b),cbind(a+b+delta))
  add(kind,isolated)
  stopifnot(fixtures[[kind]]$reference$layer_one,!fixtures[[kind]]$reference$pass)
}
designs <- p5_guard_designs()
for(kind in names(designs))add(paste0("family_",kind),p5_split_columns(designs[[kind]](300L,5L),owners))
# Cross several internal C tiles and exercise the larger polynomial/field plan.
add("wide_normal",p5_split_columns(designs$normal(1000L,20L),owners))

# Frame snapshots and plan binding: editing the caller cannot change a guard
# already prepared for that model. A different frame has different revisions.
before <- fixtures$ordinary$request
parts[[1]][1,1] <- parts[[1]][1,1]+1
stopifnot(identical(before,fixtures$ordinary$request),
  !identical(p5_joint_guard(parts)$request$Revisions,before$Revisions))

input <- file.path(root,"input.json"); output <- file.path(root,"output.json")
write_json(unname(lapply(fixtures,`[[`,"request")),input,auto_unbox=TRUE,digits=16)
rc <- system2(binary,c("-test.run=^TestJointGuardFile$","-test.v","-test.timeout=870s"),
  env=c(paste0("DSVERT_P5_JOINT_GUARD_INPUT=",input),paste0("DSVERT_P5_JOINT_GUARD_OUTPUT=",output),"GOMEMLIMIT=1250MiB"),
  stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(rc==0)
actual <- fromJSON(output,simplifyVector=FALSE)
for(i in seq_along(actual)) {
  result <- actual[[i]]; ref <- fixtures[[result$name]]$reference
  stopifnot(identical(result$pass,ref$pass),identical(result$layer_one,ref$layer_one),!result$production_release)
  if(ref$layer_one) {
    stopifnot(result$released_bits==1,result$owner_moment_releases==0,all(unlist(result$owner_bits)==ref$pass),
      identical(result$final_pass,ref$final_pass),result$exact_integer_polynomial)
    if(!ref$final_pass)stopifnot(is.null(result$client_totals)) else stopifnot(length(result$client_totals)==1L)
  } else stopifnot(result$released_bits==0,is.null(result$client_totals))
  if(result$pass)stopifnot(ref$original_G5,ref$exact_joint_pass)
  actual[[i]]$reference <- ref
}
write_json(list(owners=owners,checks=length(actual),binary_sha256=binary_sha256,results=actual,production_release=FALSE),
  file.path(root,"guard-results.json"),auto_unbox=TRUE,pretty=TRUE,digits=16)
cat("PASS: joint guard,",owners,"owners,",length(actual),"fixtures\n")
