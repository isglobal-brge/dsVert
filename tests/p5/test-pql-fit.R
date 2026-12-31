# Usage: Rscript tests/p5/test-pql-fit.R BINARY SCRATCH OWNERS
# Balanced numerical fixture only; no registration or real-data admission.
args <- commandArgs(TRUE)
library(jsonlite);library(MASS);library(nlme)
binary <- normalizePath(args[1]);root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
owners <- as.integer(args[3]);stopifnot(owners %in% 2:3)
y <- unlist(lapply(c(24,24,40,40),function(z)c(rep(1,z),rep(0,64-z))))
group <- rep(0:3,each=64)
input <- file.path(root,"input.json");output <- file.path(root,"output.json")
write_json(list(Y=y,Group=group,Owners=owners,Family="binomial"),input,auto_unbox=TRUE)
status <- system2(binary,c("-test.run=^TestPQLFitFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_P5_PQL_INPUT=",input),paste0("DSVERT_P5_PQL_OUTPUT=",output),
       paste0("GOMAXPROCS=",Sys.getenv("GOMAXPROCS","1")),"GOMEMLIMIT=1400MiB"),
 stdout=file.path(root,"pql.log"),stderr=file.path(root,"pql.err"),timeout=880)
if(status!=0 && (status==124 || any(grepl("timed out",readLines(file.path(root,"pql.err"),warn=FALSE)))))
 cat("P5_CENSORED_TIME: PQL fixture reached its deadline.\n")
stopifnot(status==0);actual <- fromJSON(output)
reference <- glmmPQL(y~1,~1|g,binomial(),data.frame(y=y,g=factor(group)),
 control=lmeControl(msTol=1e-14,tolerance=1e-12,msMaxIter=1000),verbose=FALSE)
variances <- c(as.numeric(pdMatrix(reference$modelStruct$reStruct[[1]]))*reference$sigma^2,
 reference$sigma^2)
errors <- c(coefficient=max(abs(actual$coefficients-fixef(reference))),
 variance=max(abs(actual$variance_components-variances)),
 se=max(abs(actual$se-summary(reference)$tTable[,"Std.Error"])))
write_json(list(errors=as.list(errors),coefficient=fixef(reference),variance_components=variances,
 se=summary(reference)$tTable[,"Std.Error"],loglik=as.numeric(logLik(reference)),
 method="MASS::glmmPQL default niter and stopping; nlme ML with tighter optimizer tolerances"),
 file.path(root,"reference.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
stopifnot(all(errors<1e-8),actual$passes==3,actual$certificate$Complete,actual$certificate$Pass,
 actual$whole_fit_certificate,!actual$production_release,!actual$released_group_values,
 is.null(actual$loglik),!actual$objective_defined,is.na(logLik(reference)))
actual$reference_errors <- as.list(errors)
write_json(actual,file.path(root,"pql-results.json"),pretty=TRUE,auto_unbox=TRUE,digits=16)
cat("Balanced PQL matches glmmPQL's working fits, dispersion, adjusted SE and stopping.\n")
