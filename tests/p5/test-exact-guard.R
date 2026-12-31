# Usage: Rscript tests/p5/test-exact-guard.R BINARY OUTPUT_DIRECTORY OWNERS
# Numerical H3-H5 observer feeding the actual H6 component, explicitly not a
# protected end-to-end guard. Only the eight authorized refusal constructions.
args <- commandArgs(TRUE); library(jsonlite)
binary <- normalizePath(args[1]); root <- normalizePath(args[2],mustWork=FALSE)
owners <- as.integer(args[3]); stopifnot(owners %in% 2:3)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
source("tests/p5/exact-guard-reference.R")
set.seed(20261231+owners); n <- 512L; fixtures <- refs <- list()
add <- function(name,parts,rho=1,...) {
  b <- p5_exact_numeric(p5_exact_prepare(parts,...),keep_h=TRUE)
  v <- p5_exact_decision(b,rho)
  # Out-of-range failed inverse values are observer fixtures for a false H3
  # check, not a claimed share conversion or protected clamp.
  bounded <- function(x)ifelse(is.finite(x),pmin(2^62,pmax(0,ceiling(x))),2^62)
  h <- ifelse(is.finite(b$h),pmin(2^17-1,pmax(0,b$h)),2^17-1)
  request <- list(Name=name,Owners=owners,K=b$k,H=as.list(h),Rho=as.character(rho),Delta="1/4096",
    Residual=sprintf("%.0f",bounded(b$residual*2^64)),Norm=sprintf("%.0f",bounded(b$inverse_norm^2*2^20)),
    ResidualLimit=sprintf("%.0f",2^24),NormLimit=sprintf("%.0f",floor(b$inverse_limit^2*2^20)))
  # H6's own predicate; layer one would run before it in a full guard.
  request$Want <- b$condition && rho*sum(head(sort(h,TRUE),b$k-1L))/2^16 < .9-b$delta
  fixtures[[name]] <<- request
  b$h <- NULL; refs[[name]] <<- c(b,list(layer_one=v$local,pass=v$pass,rho=rho))
}
parts <- p5_split_columns(matrix(rnorm(n*6),n),owners)
add("ordinary",parts); add("no_intercept",parts,intercept=FALSE)
add("k_five",parts,k=5L);add("rho_four",parts,rho=4)
eligible <- lapply(seq_len(owners),function(o)seq_len(n)%%(17L+o)!=0L)
add("private_eligibility",parts,eligible=eligible)
for(kind in c("isolating","two_people","near_isolating","tiny_perturbation")) {
  a <- rnorm(n);b <- rnorm(n);delta <- numeric(n)
  delta[17] <- if(kind=="tiny_perturbation")1e-9 else 1
  if(kind=="two_people")delta[31] <- 1
  if(kind=="near_isolating")delta <- delta+rnorm(n,sd=.001)
  parts <- if(owners==2L)list(cbind(a),cbind(a+delta)) else list(cbind(a),cbind(b),cbind(a+b+delta))
  add(kind,parts);stopifnot(refs[[kind]]$layer_one,!refs[[kind]]$pass)
}
for(noise in c(.05,1e-5)) {
  a <- rnorm(n);b <- rnorm(n)
  parts <- if(owners==2L)list(cbind(a),cbind(a+rnorm(n,sd=noise))) else
    list(cbind(a),cbind(b),cbind(a+rnorm(n,sd=noise)))
  name <- paste0("duplicate_",noise);add(name,parts)
  stopifnot(refs[[name]]$pooled_top<.9,refs[[name]]$pass==(noise==.05))
}
input <- file.path(root,"input.json"); output <- file.path(root,"output.json")
write_json(unname(fixtures),input,auto_unbox=TRUE,digits=16)
rc <- system2(binary,c("-test.run=^TestExactGuardCircuitFile$","-test.v","-test.timeout=870s"),
  env=c(paste0("DSVERT_GUARD_INPUT=",input),paste0("DSVERT_GUARD_OUTPUT=",output),"GOMEMLIMIT=1450MiB"),
  stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=880)
stopifnot(rc==0)
actual <- fromJSON(output,simplifyVector=FALSE)
for(i in seq_along(actual)) {
  a <- actual[[i]]; ref <- refs[[a$name]]
  stopifnot(identical(a$pass,fixtures[[a$name]]$Want),a$output_bits==1,!a$protected_arithmetic,!a$production_release)
  actual[[i]]$reference <- ref
}
write_json(list(scope="numerical oracle plus native H6 component; H3-H5 not protected",owners=owners,
  checks=length(actual),results=actual),file.path(root,"fixtures.json"),auto_unbox=TRUE,pretty=TRUE,digits=16)
cat("PASS:",length(actual),"H6 component fixtures for",owners,"owners\n")
