# Profile the actual R -> private-file -> Go boundary, using synthetic input.
# Usage: Rscript r-boundary.R SERVER_SOURCE GO_BINARY OUTPUT_DIRECTORY
args <- commandArgs(TRUE)
stopifnot(length(args) == 3L)
main <- function() {
pkgload::load_all(args[[1L]], quiet = TRUE, helpers = FALSE)
options(dsvert.mpc_binary = normalizePath(args[[2L]], mustWork = TRUE))
dir.create(args[[3L]], recursive = TRUE, showWarnings = FALSE)
root <- tempfile("dsvert-boundary-state-", tmpdir = normalizePath(file.path(args[[1L]], "..")))
stopifnot(dir.create(root, mode = "0700"))
Sys.setenv(DSVERT_STATE_DIR = root)
on.exit({ Rprof(NULL); unlink(root, recursive = TRUE) }, add = TRUE)
call_mpc <- getFromNamespace(".callMpcTool", "dsVert")
encode_json <- getFromNamespace(".dsvert_mpc_encode_json", "dsVert")
set.seed(20261205)
invisible(call_mpc("k2-float-to-fp", list(values = c(1, 2), frac_bits = 50, ring = "ring127")))
Rprof(file.path(args[[3L]], "r-boundary.Rprof"), interval = .01,
      memory.profiling = TRUE)
rows <- list()
for (n in c(1000L, 10000L, 100000L)) for (p in c(5L, 20L)) {
  x <- rnorm(n * p)
  input <- list(values = x, frac_bits = 50, ring = "ring127")
  elapsed <- system.time(out <- call_mpc("k2-float-to-fp", input))[["elapsed"]]
  rows[[length(rows) + 1L]] <- data.frame(n = n, p = p, operation = "float-to-fp",
    seconds = elapsed,
    input_json_bytes = nchar(encode_json(input), type = "bytes") + 1L,
    output_base64_bytes = nchar(out$fp_data, type = "bytes"))
  input <- list(a = out$fp_data, b = out$fp_data, frac_bits = 50, ring = "ring127")
  elapsed <- system.time(call_mpc("k2-fp-add", input))[["elapsed"]]
  rows[[length(rows) + 1L]] <- data.frame(n = n, p = p, operation = "fp-add",
    seconds = elapsed, input_json_bytes = nchar(encode_json(input), type = "bytes") + 1L,
    output_base64_bytes = nchar(out$fp_data, type = "bytes"))
}
Rprof(NULL)
write.csv(do.call(rbind, rows), file.path(args[[3L]], "r-boundary.csv"), row.names = FALSE)
capture.output(summaryRprof(file.path(args[[3L]], "r-boundary.Rprof"), memory = "both"),
               file = file.path(args[[3L]], "r-boundary-profile.txt"))
}
main()
