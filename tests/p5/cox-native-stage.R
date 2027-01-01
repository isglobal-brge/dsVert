# Run a final native stage without combining it with the final guard.
# The original frozen harness still generates and binds the fixture, and the
# ordinary harness must subsequently run its final guard and R comparison.
args <- commandArgs(TRUE)
harness <- Sys.getenv("DSVERT_COX_HARNESS", "tests/p5/cox-scale.R")
stopifnot(harness %in% c("tests/p5/cox-scale.R", "tests/p5/cox-gaps.R", "tests/p5/cox-price.R"))
lines <- readLines(harness, warn=FALSE)
boundary <- which(lines == 'source("tests/p5/scale-fit-gates.R")')
stopifnot(length(boundary) == 1L)
# Reuse the unchanged original preflight, including deterministic input
# generation and all its input/native/guard/harness/helper identity checks.
eval(parse(text=lines[seq_len(boundary-1L)]), envir=.GlobalEnv)
stopifnot(isTRUE(gates$initial$pass), file.exists(file.path(root,"state.json")))
state <- fromJSON(file.path(root,"state.json"))
stopifnot(isTRUE(state$Final))
stage <- list(original=identity, stage=digest::digest(file="tests/p5/cox-native-stage.R",algo="sha256"))
stagefile <- file.path(root,"native-stage-identity.rds")
if(file.exists(stagefile))stopifnot(identical(readRDS(stagefile),stage))else saveRDS(stage,stagefile)
write_json(stage,file.path(root,"native-stage-identity.json"),auto_unbox=TRUE,pretty=TRUE)
stopifnot(!file.exists(output) || !isTRUE(fromJSON(output)$completed))
rc <- system2(binary,c("-test.run=^TestCoxScaleFile$","-test.v","-test.timeout=870s"),
 env=c(paste0("DSVERT_COX_INPUT=",input),paste0("DSVERT_COX_OUTPUT=",output),
       paste0("DSVERT_COX_STATE=",file.path(root,"state.json")),
       paste0("DSVERT_COX_PASSES=",Sys.getenv("DSVERT_COX_PASSES","1")),"GOMEMLIMIT=1250MiB"),
 stdout=file.path(root,"native.log"),stderr=file.path(root,"native.err"),timeout=875)
stopifnot(rc==0)
actual <- fromJSON(output)
stopifnot(identical(actual$production_release,FALSE), isTRUE(actual$continuation) || isTRUE(actual$completed))
if(isTRUE(actual$completed))stopifnot(isTRUE(actual$certificate$Pass),isTRUE(actual$certificate$Complete),identical(actual$guard_integrated,FALSE))
cat("CONTINUE Cox native final stage; final guard and comparison remain required\n")
