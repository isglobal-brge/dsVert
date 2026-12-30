# Internal, unregistered DSI fan-out relay substrate.  It moves only opaque,
# peer-authenticated envelopes; no DataSHIELD *DS entrypoint is exposed yet.

#' Remove only a relay-created private spool directory.
#' @keywords internal
.dsvert_relay_close <- function(ss) {
  state <- if (is.environment(ss)) ss$.dsvert_dsi_relay else NULL
  if (!is.environment(state)) return(invisible(FALSE))
  path <- state$spool
  session_dir <- .assert_session_dir(ss)
  relay_root <- file.path(session_dir, "relay")
  .dsvert_session_private_directory(
    relay_root, "private relay spool directory")
  parent_ok <- is.character(path) && length(path) == 1L &&
    identical(normalizePath(dirname(path), mustWork = FALSE),
              normalizePath(relay_root, mustWork = FALSE))
  name_ok <- is.character(path) && length(path) == 1L &&
    grepl("^relay-[0-9a-f]{16}-[A-Za-z0-9]+$", basename(path))
  if (!parent_ok || !name_ok)
    stop("Refusing to remove an invalid relay spool path.", call. = FALSE)
  if (dir.exists(path)) unlink(path, recursive = TRUE)
  ss$.dsvert_dsi_relay <- NULL
  invisible(TRUE)
}

