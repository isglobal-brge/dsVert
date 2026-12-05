args <- commandArgs(TRUE)
root <- args[[1L]]
path <- args[[2L]]
writeLines(paste(digest::digest(file = file.path(root, path), algo = "sha256"), path, sep = "  "),
  file.path(root, "SHA256SUMS"))
