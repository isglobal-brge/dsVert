# Synthetic whole-fit comparison. Usage: Rscript tests/p5/cox-gaps.R
# NATIVE GUARD RESULT_DIRECTORY OWNERS N P VARIANT
args <- commandArgs(TRUE)
library(jsonlite); library(survival)
binary <- normalizePath(args[1]); guard <- normalizePath(args[2])
root <- normalizePath(args[3],mustWork=FALSE)
owners <- as.integer(args[4]); n <- as.integer(args[5]); p <- as.integer(args[6]); variant <- args[7]
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
stopifnot(n%%20L==0L,p>=1L,owners%in%2:3)
set.seed(58303)
# Antipodal pairs give well-conditioned fixtures at every requested scale.
# A small perturbation makes the fitted root nonzero; no reference estimate
# or information matrix is supplied to the optimizer.
base <- matrix(runif((n/2)*p,-.75,.75),n/2,p)
X <- base[rep(seq_len(n/2),each=2L),,drop=FALSE]*rep(c(1,-1),n/2)
X[2,1] <- X[2,1]+.015
time <- rep(seq_len(n/2),each=2L)
status <- as.integer(time<=n/20L)
if(variant=="rare")status <- as.integer(time<=3L)
if(variant%in%c("exact4","exact-status","efron-status")) {
 time <- ceiling(time/2)
 status <- as.integer(time<=n/40L)
}
ties <- if(variant%in%c("efron","efron-status"))"efron" else if(variant%in%c("exact","exact4","exact-status"))"exact" else "breslow"
request <- list(X=X,Time=time,Status=status,ColumnOwners=(seq_len(p)-1L)%%owners,
 Owners=owners,TimeOwner=0L,EntryOwner=0L,StatusOwner=if(variant%in%c("status","efron-status","exact-status"))owners-1L else 0L,
 StrataOwner=0L,Events=sum(status),Cap=4L,Ties=ties)
if(variant%in%c("strata","strata-owner"))request$Strata <- (time-1L)%%2L
if(variant=="strata-owner")request$StrataOwner <- owners-1L
if(variant%in%c("start-stop","split"))request$Entry <- pmax(0,floor(time/8)-1)
if(variant=="split")request$EntryOwner <- 1L
input <- file.path(root,"input.json"); output <- file.path(root,"native.json")
write_json(request,input,auto_unbox=TRUE,digits=NA)
identity <- list(input=digest::digest(file=input,algo="sha256"),native=digest::digest(file=binary,algo="sha256"),guard=digest::digest(file=guard,algo="sha256"),harness=digest::digest(file="tests/p5/cox-gaps.R",algo="sha256"),helper=digest::digest(file="tests/p5/scale-fit-gates.R",algo="sha256"))
idfile <- file.path(root,"identity.rds")
if(file.exists(idfile))stopifnot(identical(readRDS(idfile),identity))else saveRDS(identity,idfile)
gatesfile <- file.path(root,"gates.rds"); gates <- if(file.exists(gatesfile))readRDS(gatesfile)else list()
source("tests/p5/scale-fit-gates.R")
if(is.null(gates$initial)) {
 gates$initial <- p5_scale_gate(guard,request,root,"initial",rho=4)
 saveRDS(gates,gatesfile);stopifnot(gates$initial$pass)
 cat("CONTINUE Cox initial guard completed\n");quit(status=0)
}
stopifnot(gates$initial$pass)
if(!file.exists(output)||!isTRUE(fromJSON(output)$completed)) {
 if(Sys.getenv("DSVERT_UNIT_PREPARE_ONLY")=="1") {
  writeLines("initial guard and input prepared",file.path(root,".native-ready"))
  cat("CONTINUE Cox prepared native phase\n");quit(status=0)
 }
 rc <- system2(binary,c("-test.run=^TestCoxScaleFile$","-test.v","-test.timeout=870s"),
  env=c(paste0("DSVERT_COX_INPUT=",input),paste0("DSVERT_COX_OUTPUT=",output),
        paste0("DSVERT_COX_STATE=",file.path(root,"state.json")),
        paste0("DSVERT_COX_PASSES=",Sys.getenv("DSVERT_COX_PASSES","2")),"GOMEMLIMIT=1250MiB"),
  stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=875)
 stopifnot(rc==0)
}
actual <- fromJSON(output)
if(isTRUE(actual$continuation)){cat("CONTINUE Cox passes",actual$passes,"\n");quit(status=0)}
if(!isTRUE(actual$completed)) {
 write_json(list(status="engine retained; share route incomplete",route=actual$route,production_release=FALSE),file.path(root,"comparison.json"),pretty=TRUE,auto_unbox=TRUE)
 quit(status=0)
}
stopifnot(actual$final_band<.5,actual$certificate$Pass,actual$certificate$Complete)
# Explicit final exact joint guard on the same frozen design. H8/G15 scope;
# risk-set influence and exact per-person weighted leverage are not claimed.
if(is.null(gates$final)) {
 gates$final <- p5_scale_gate(guard,request,root,"final",rho=4)
 saveRDS(gates,gatesfile)
}
stopifnot(gates$final$pass)
actual$guard_integrated <- TRUE;actual$gates <- gates;actual$admitted <- TRUE
actual$guard_scope <- "H8/G15 fixed-effects design, rho=4, final enclosure inside predictor band 1/2"
guardBytes <- function(g)g$measurement$arithmetic$native_payload_bytes+sum(vapply(g$measurement$circuits,function(x)x$native_payload_bytes,numeric(1)))
guardRounds <- function(g)g$measurement$arithmetic$scheduled_rounds+sum(vapply(g$measurement$circuits,function(x)x$scheduled_rounds,numeric(1)))
actual$price <- list(native_payload_bytes=actual$share_layer$cost$native_payload_bytes+guardBytes(gates$initial)+guardBytes(gates$final),
 scheduled_rounds=actual$share_layer$cost$scheduled_rounds+guardRounds(gates$initial)+guardRounds(gates$final),
 native_seconds=actual$seconds+gates$initial$measurement$elapsed_seconds+gates$final$measurement$elapsed_seconds,
 includes=if(isTRUE(actual$live_session))"one resident native session and both exact joint guards; excludes federation/alignment and relay envelopes" else "fresh-session continuation overhead and both exact joint guards; excludes federation/alignment and relay envelopes",
 native_time_scope=if(isTRUE(actual$live_session))"elapsed session time includes checkpoint waits; command wall and CPU time are recorded separately" else "sum of native command elapsed times")
D <- data.frame(time=time,status=status,X);names(D)[-(1:2)] <- paste0("x",seq_len(p))
response <- "Surv(time,status)"; terms <- paste0("x",seq_len(p))
if(!is.null(request[["Entry"]])){D$entry<-request[["Entry"]];response<-"Surv(entry,time,status)"}
if(!is.null(request[["Strata"]])){D$stratum<-request[["Strata"]];terms<-c(terms,"strata(stratum)")}
ref <- survival::coxph(reformulate(terms,response),data=D,ties=ties,
 control=coxph.control(eps=1e-13,iter.max=100,toler.chol=1e-14))
errors <- c(coefficient=max(abs(actual$coefficients-coef(ref))),se=max(abs(actual$se-sqrt(diag(vcov(ref))))),loglik=abs(actual$loglik-tail(ref$loglik,1)))
stopifnot(all(errors[1:2]<1e-8),errors[3]<1e-8*max(1,abs(tail(ref$loglik,1))),!actual$production_release,actual$share_layer$slot_openings==0)
write_json(list(status="completed whole fit and final exact joint guard",variant=variant,errors=as.list(errors),reference="survival::coxph",actual=actual),file.path(root,"comparison.json"),pretty=TRUE,auto_unbox=TRUE,digits=NA)
cat("PASS Cox",variant,owners,"owners n",n,"p",p,"maximum error",max(errors),"\n")
