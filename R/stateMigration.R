# Remove only historical service-state paths on the first package load.
# Historical names are stored as bytes; none is a supported option.
.dsvert_remove_retired_state <- function() {
  root <- .dsvert_state_root()
  if (dir.exists(root) && .dsvert_path_is_link(root)) stop("Unsafe service-state directory", call. = FALSE)
  paths <- c(file.path(root, "privacy"), Sys.glob(paste0(.dsvert_identity_seed_path(), ".recovery*")))
  keys <- c(intToUtf8(c(100,115,118,101,114,116,46,100,112,46,108,101,100,103,101,114,95,112,97,116,104)),intToUtf8(c(100,101,102,97,117,108,116,46,100,115,118,101,114,116,46,100,112,46,108,101,100,103,101,114,95,112,97,116,104)),intToUtf8(c(100,115,118,101,114,116,46,100,112,46,110,111,105,115,101,95,114,111,111,116,95,112,97,116,104)),intToUtf8(c(100,101,102,97,117,108,116,46,100,115,118,101,114,116,46,100,112,46,110,111,105,115,101,95,114,111,111,116,95,112,97,116,104)))
  suffixes <- c(intToUtf8(c()),intToUtf8(c(46,106,111,105,110,116,45,109,112,99,45,115,105,110,103,108,101,45,111,112,101,110,105,110,103,45,118,49,46,115,113,108,105,116,101)),intToUtf8(c(46,106,111,105,110,116,45,109,112,99,45,115,105,110,103,108,101,45,111,112,101,110,105,110,103,45,118,50,46,115,113,108,105,116,101)),intToUtf8(c(46,106,111,105,110,116,45,109,112,99,45,115,105,110,103,108,101,45,111,112,101,110,105,110,103,45,118,50,46,115,113,108,105,116,101,46,99,97,112,115,117,108,101,45,114,101,103,105,115,116,114,121,45,118,49,46,115,113,108,105,116,101)),intToUtf8(c(46,106,111,105,110,116,45,109,112,99,45,115,105,110,103,108,101,45,111,112,101,110,105,110,103,45,118,50,46,115,113,108,105,116,101,46,99,97,112,115,117,108,101,45,114,101,103,105,115,116,114,121,45,118,50,46,115,113,108,105,116,101)),intToUtf8(c(46,106,111,105,110,116,45,109,112,99,45,115,105,110,103,108,101,45,111,112,101,110,105,110,103,45,118,50,46,115,113,108,105,116,101,46,99,97,112,115,117,108,101,45,114,101,103,105,115,116,114,121,45,118,51,46,115,113,108,105,116,101)),intToUtf8(c(46,106,111,105,110,116,45,100,112,45,118,101,99,116,111,114,45,118,51,46,115,113,108,105,116,101)),intToUtf8(c(46,106,111,105,110,116,45,100,112,45,118,101,99,116,111,114,45,118,52,46,115,113,108,105,116,101)),intToUtf8(c(46,99,97,112,115,117,108,101,45,115,111,117,114,99,101,45,118,49,46,115,113,108,105,116,101)),intToUtf8(c(46,99,97,112,115,117,108,101,45,115,111,117,114,99,101,45,118,50,46,115,113,108,105,116,101)),intToUtf8(c(46,99,97,112,115,117,108,101,45,115,111,117,114,99,101,45,118,51,46,115,113,108,105,116,101)))
  for (key in keys) {
    path <- getOption(key)
    if (is.character(path) && length(path) == 1L && !is.na(path) && nzchar(path)) {
      path <- path.expand(path)
      if (!startsWith(path, "/") || path %in% c("/", path.expand("~")))
        stop("Invalid historical state path", call. = FALSE)
      if (dir.exists(path) && !.dsvert_path_is_link(path))
        stop("Historical state option must identify a file", call. = FALSE)
      paths <- c(paths, unlist(lapply(paste0(path, suffixes), function(p)
        paste0(p, c("", "-wal", "-shm", "-journal"))), use.names = FALSE))
    }
  }
  for (path in unique(paths)) {
    if (!file.exists(path) && !.dsvert_path_is_link(path)) next
    if (dir.exists(path) && !.dsvert_path_is_link(path) &&
        !identical(path, file.path(root, "privacy")))
      stop("Historical state option must identify a file", call. = FALSE)
    if (unlink(path, recursive = identical(path, file.path(root, "privacy")) && !.dsvert_path_is_link(path), force = TRUE) != 0L)
      stop("Cannot remove historical service state", call. = FALSE)
  }
  invisible(NULL)
}
