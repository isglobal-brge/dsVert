# Synthetic C/B/engine fit. Only entry uses the dealer by default.
# Build internal/mpc with -tags dsvert_p5_test, then supply its test binary.
# Usage: Rscript tests/p5/test-cox-engine.R TEST_BINARY SCRATCH_DIRECTORY
args <- commandArgs(TRUE)
binary <- normalizePath(args[1]); root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
library(jsonlite); library(survival)
set.seed(5306)
n <- 24L; X <- cbind(x=sample(rep(-1:1,8)),z=sample(rep(-1:1,8)))
time <- rep(1:4,each=6); status <- rep(c(1L,1L,1L,1L,0L,0L),4)
fixtures <- list(tied=list(X=X,Time=time,Status=status,Strata=rep(1L,n)),
  stratified=list(X=X,Time=rep(1:3,each=4,times=2),Status=status,Strata=rep(1:2,each=12)))
fixtures$efron <- fixtures$tied; fixtures$efron$Ties <- "efron"
fixtures$startstop <- fixtures$tied; fixtures$startstop$Start <- rep(c(0L,0L,0L,1L,1L,2L),each=4)
# Preserve valid intervals while retaining delayed entries.
fixtures$startstop$Time <- fixtures$startstop$Time+fixtures$startstop$Start
exactX <- matrix(rep(c(-1,-1,-1,1,1,-1,1,1,0,0,0,0),4),ncol=2,byrow=TRUE)
exactStatus <- rep(c(1L,0L,0L,1L,0L,0L),4)
exactStatus[22] <- 0L; exactStatus[23] <- 1L
fixtures$exact <- list(X=exactX,Time=rep(1L,n),Status=exactStatus,Strata=rep(1:4,each=6),Ties="exact")
smallX <- matrix(rep(c(-1,-1,-1,1,1,-1,1,1),4),ncol=2,byrow=TRUE)
smallStatus <- rep(c(1L,0L,0L,1L),4); smallStatus[16] <- 0L; smallStatus[15] <- 1L
fixtures[["exact-small"]] <- list(X=smallX,Time=rep(1L,16),Status=smallStatus,Strata=rep(1:4,each=4),Ties="exact")
fixtures[["efron-small"]] <- fixtures[["exact-small"]]; fixtures[["efron-small"]]$Ties <- "efron"
# Two risk sets with paired deaths keep the real-preprocessing fixture bounded
# while exercising nonzero coefficients, ties and strata together.
pairX <- smallX; pairX[c(8,16),2] <- 0L
pairStatus <- rep(c(1L,0L,0L,1L,0L,0L,0L,0L),2)
pairStatus[12] <- 0L; pairStatus[16] <- 1L
fixtures[["exact-pairs"]] <- list(X=pairX,Time=rep(1L,16),Status=pairStatus,Strata=rep(1:2,each=8),Ties="exact")
fixtures[["efron-pairs"]] <- fixtures[["exact-pairs"]]; fixtures[["efron-pairs"]]$Ties <- "efron"
fixtures[["tied-pairs"]] <- fixtures[["exact-pairs"]]; fixtures[["tied-pairs"]]$Ties <- "breslow"
# Scale calibration has 100 distinct event times and a nonzero fitted score.
# This is a separate workload, never a multiplier on the small-fixture price.
set.seed(5371)
fixtures[["scale-E100"]] <- list(X=cbind(sample(rep(c(-1L,1L),500)),
  sample(rep(c(-1L,1L),500))),Time=rep(1:100,each=10),
  Status=rep(c(1L,rep(0L,9)),100),Strata=rep(1L,1000),Ties="breslow")
selected <- if(length(args)>=3L)args[3] else "tied"
owners <- if(length(args)>=4L)as.integer(args[4]) else 2L
backend <- if(length(args)>=5L)args[5] else "MASCOT"
stopifnot(selected %in% names(fixtures), owners %in% 2:3, backend %in% c("MASCOT","dealer"))
fixtures <- fixtures[selected]
records <- list()
for(name in names(fixtures)) {
  data <- fixtures[[name]]
  data$Owners <- owners; data$Backend <- backend
  if(is.null(data$Ties))data$Ties <- "breslow"
  bits <- Sys.getenv("DSVERT_P5_BITS", "")
  if(nzchar(bits))data$BitBackend <- bits
  input <- file.path(root,paste0(name,"-input.json")); output <- file.path(root,paste0(name,"-output.json"))
  write_json(data,input,auto_unbox=TRUE)
  segmented <- nzchar(Sys.getenv("DSVERT_P5_SEGMENT_ROOT"))
  status_code <- system2(binary,c("-test.run=^TestCoxEngineFile$","-test.v",if(segmented)"-test.timeout=0" else "-test.timeout=870s"),
    env=c(paste0("DSVERT_P5_COX_INPUT=",input),paste0("DSVERT_P5_COX_OUTPUT=",output),paste0("GOMAXPROCS=",Sys.getenv("GOMAXPROCS","1")),paste0("GOMEMLIMIT=",Sys.getenv("GOMEMLIMIT","1200MiB"))),
    stdout=file.path(root,paste0(name,".log")),stderr=file.path(root,paste0(name,".err")),timeout=if(segmented)0 else 880)
  if(status_code!=0 && (status_code==124 || any(grepl("timed out",readLines(file.path(root,paste0(name,".err")),warn=FALSE)))))
    cat("P5_CENSORED_TIME: native Cox fixture reached its deadline.\n")
  stopifnot(status_code==0)
  actual <- fromJSON(output)
  frame <- data.frame(x=data$X[,1],z=data$X[,2],time=data$Time,status=data$Status,stratum=data$Strata)
  if(!is.null(data$Start))frame$start <- data$Start
  formula <- if(is.null(data$Start))Surv(time,status)~x+z+strata(stratum) else Surv(start,time,status)~x+z+strata(stratum)
  reference <- coxph(formula,data=frame,ties=data$Ties,
    control=coxph.control(eps=1e-13,toler.chol=1e-14,iter.max=100))
  error <- c(coefficient=max(abs(actual$coefficients-coef(reference))),
    se=max(abs(actual$se-sqrt(diag(vcov(reference))))),loglik=abs(actual$loglik-tail(reference$loglik,1)))
  stopifnot(error[1]<1e-8,error[2]<1e-8,error[3]<1e-8*max(1,abs(tail(reference$loglik,1))),
    actual$certificate$Complete,actual$certificate$Pass,!actual$production_release,
    actual$test_dealer_entry,actual$preprocessing$backend==backend,
    actual$preprocessing$dealer_entry_only==(backend=="MASCOT"),actual$cold_reciprocals==0,actual$final_information_passes==1,
    actual$final_mean_products==2*actual$events)
  # The R reference has its own binary64 solver error; exact certificate tests
  # are inside the native fixture. Retain the observed comparison separately.
  actual$reference_errors <- as.list(error)
  records[[name]] <- actual
}
write_json(records,file.path(root,"cox-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Protected Cox fixture and whole-fit numerical certificate pass against coxph.\n")
