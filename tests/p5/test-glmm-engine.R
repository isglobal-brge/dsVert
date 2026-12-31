# Conditional objective check, not an outer GLMM fit or a whole-fit certificate.
# Usage: Rscript tests/p5/test-glmm-engine.R BINARY SCRATCH FAMILY OWNERS
args <- commandArgs(TRUE)
library(jsonlite);library(lme4)
binary <- normalizePath(args[1]);root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
family <- args[3];owners <- as.integer(args[4]);beta <- .125
stopifnot(family %in% c("binomial","poisson"),owners %in% 2:3)
y <- if(family=="binomial")c(0,0,0,0,0,1,0,1,1,1,1,1) else c(0,1,0,1,1,1,1,2,2,2,3,3)
group <- rep(0:3,each=3)
input <- file.path(root,"input.json");output <- file.path(root,"output.json")
write_json(list(Y=y,Group=group,Owners=owners,Family=family,Beta=beta),input,auto_unbox=TRUE)
status <- system2(binary,c("-test.run=^TestGLMMLaplaceFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_GLMM_INPUT=",input),paste0("DSVERT_P5_GLMM_OUTPUT=",output),
       paste0("GOMAXPROCS=",Sys.getenv("GOMAXPROCS","1")),"GOMEMLIMIT=1400MiB"),
 stdout=file.path(root,"glmm.log"),stderr=file.path(root,"glmm.err"),timeout=880)
if(status!=0 && (status==124 || any(grepl("timed out",readLines(file.path(root,"glmm.err"),warn=FALSE)))))
  cat("P5_CENSORED_TIME: conditional Laplace fixture reached its deadline.\n")
stopifnot(status==0);actual <- fromJSON(output)
d <- data.frame(y=y,g=factor(group))
devfun <- glmer(y~1+(1|g),d,family=family,nAGQ=1,devFunOnly=TRUE,
 control=glmerControl(tolPwrss=1e-14,calc.derivs=FALSE))
reference <- -devfun(c(.25,beta))/2
error <- abs(actual$loglik-reference)
stopifnot(error<1e-8,actual$absolute_error_upper<1e-8,
 error<=actual$absolute_error_upper+64*.Machine$double.eps*max(1,abs(reference)),!actual$production_release,!actual$whole_fit_certificate,
 !actual$released_group_values,actual$steps==8L)
actual$reference_error <- error
write_json(actual,file.path(root,"glmm-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Conditional Laplace objective matches glmer(nAGQ=1); outer fit remains pending.\n")
