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

.dsvert_link_count <- function(path) {
  value <- tryCatch(
    fs::file_info(path, follow = FALSE)$hard_links[[1L]],
    error = function(e) NA_real_)
  if (!is.numeric(value) || length(value) != 1L || is.na(value) ||
      !is.finite(value) || value < 1 || value != floor(value)) {
    stop("Cannot verify the service key hard-link count", call. = FALSE)
  }
  as.numeric(value)
}

.dsvert_private_directory <- function(path,
                                                .allow_test_path = FALSE) {
  if (!identical(.Platform$OS.type, "unix")) {
    stop("File-backed service keys require POSIX owner-only permissions",
         call. = FALSE)
  }
  expanded <- path.expand(path)
  if (!grepl("^/", expanded)) {
    stop("The service key key path must be absolute", call. = FALSE)
  }
  if (!isTRUE(.allow_test_path)) {
    .dsvert_reject_ephemeral_or_library_path(expanded)
  }
  parent <- dirname(expanded)
  if (!dir.exists(parent) &&
      !dir.create(parent, recursive = TRUE, showWarnings = FALSE,
                  mode = "0700")) {
    stop("Could not create the private service key directory",
         call. = FALSE)
  }
  if (.dsvert_path_is_link(parent)) {
    stop("The service key directory must not be a symbolic link",
         call. = FALSE)
  }
  Sys.chmod(parent, mode = "0700")
  if (!.dsvert_private_mode(parent, directory = TRUE)) {
    stop("The service key key directory must be owned by the service account with mode 0700",
         call. = FALSE)
  }
  canonical_path <- file.path(
    normalizePath(parent, winslash = "/", mustWork = TRUE),
    basename(expanded))
  # Re-apply the location policy after resolving every existing symlink
  # component. Otherwise an apparently persistent path could traverse an
  # ancestor symlink into a temporary or installed-library tree.
  if (!isTRUE(.allow_test_path)) {
    .dsvert_reject_ephemeral_or_library_path(canonical_path)
  }
  canonical_path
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

.dsvert_canonical_json <- function(value) {
  as.character(jsonlite::toJSON(
    value, auto_unbox = TRUE, null = "null", na = "null", digits = 17,
    pretty = FALSE
  ))
}

.dsvert_canonical_query_value <- function(value) {
  if (is.null(value)) return(NULL)
  if (is.object(value)) {
    stop("The canonical protocol message contains an unsupported value type",
         call. = FALSE)
  }
  if (is.list(value)) {
    fields <- names(value)
    if (!is.null(fields)) {
      if (anyNA(fields) || any(!nzchar(fields)) || anyDuplicated(fields)) {
        stop("The canonical protocol message contains invalid object fields",
             call. = FALSE)
      }
      value <- value[order(fields, method = "radix")]
    }
    return(lapply(value, .dsvert_canonical_query_value))
  }
  if (!typeof(value) %in% c(
        "logical", "integer", "double", "character")) {
    stop("The canonical protocol message contains an unsupported value type",
         call. = FALSE)
  }
  if (!is.null(names(value))) {
    stop("Canonical protocol message vectors must be unnamed", call. = FALSE)
  }
  if (anyNA(value) || (is.numeric(value) && any(!is.finite(value)))) {
    stop("The canonical protocol message contains a missing or non-finite value",
         call. = FALSE)
  }
  if (is.character(value)) {
    return(enc2utf8(unname(value)))
  }
  if (is.numeric(value)) {
    value <- unname(as.numeric(value))
    # JSON has one numeric type. Normalising signed zero and R's
    # integer/double distinction prevents syntactic rerolls of the same query.
    value[value == 0] <- 0
    return(value)
  }
  unname(value)
}


.dsvert_sync_file <- function(path) {
  sync <- Sys.which("sync")
  if (!nzchar(sync)) return(invisible(FALSE))
  status <- suppressWarnings(tryCatch(
    system2(sync, c("-f", shQuote(path)), stdout = FALSE, stderr = FALSE),
    error = function(e) 1L))
  invisible(identical(as.integer(status), 0L))
}

.dsvert_identity_require_sync <- function(path, what) {
  if (!isTRUE(.dsvert_sync_file(path))) {
    stop("Could not durably synchronize the ", what,
         "; the peer identity remains unavailable", call. = FALSE)
  }
  invisible(NULL)
}
