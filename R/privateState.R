# Private service files and deterministic protocol encoding.
.dsvert_path_is_link <- function(path) {
  link <- Sys.readlink(path)
  length(link) != 1L || (!is.na(link) && nzchar(link))
}

.dsvert_path_below <- function(path, root) {
  identical(path, root) || startsWith(path, paste0(root, "/"))
}

.dsvert_reject_ephemeral_or_library_path <- function(
    path, what = "service key") {
  expanded <- path.expand(path)
  parent <- normalizePath(dirname(expanded), winslash = "/",
                          mustWork = FALSE)
  forbidden <- c("/tmp", "/var/tmp", "/dev/shm", tempdir())
  forbidden <- unique(vapply(forbidden, function(candidate) {
    if (file.exists(candidate)) {
      normalizePath(candidate, winslash = "/", mustWork = TRUE)
    } else {
      candidate
    }
  }, character(1L)))
  library_roots <- c(.libPaths(), system.file(package = "dsVert"))
  library_roots <- library_roots[nzchar(library_roots)]
  library_roots <- unique(vapply(library_roots, normalizePath,
    character(1L), winslash = "/", mustWork = FALSE))
  if (any(vapply(c(forbidden, library_roots), function(root) {
    .dsvert_path_below(parent, root)
  }, logical(1L)))) {
    stop("The ", what,
         " must be outside temporary and installed-library trees",
         call. = FALSE)
  }
  invisible(NULL)
}

.dsvert_private_mode <- function(path, directory = FALSE) {
  info <- file.info(path)
  if (nrow(info) != 1L || is.na(info$isdir) ||
      !identical(isTRUE(info$isdir), isTRUE(directory))) return(FALSE)
  mode <- suppressWarnings(as.integer(info$mode[[1L]]))
  expected <- if (directory) strtoi("700", base = 8L) else
    strtoi("600", base = 8L)
  owner <- Sys.info()[["user"]]
  owner_ok <- is.character(owner) && length(owner) == 1L && nzchar(owner) &&
    is.character(info$uname[[1L]]) && !is.na(info$uname[[1L]]) &&
    identical(info$uname[[1L]], owner)
  isTRUE(is.finite(mode) && mode == expected && owner_ok)
}

