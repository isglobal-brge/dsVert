#' @title Session Management
#' @description Per-login storage for admitted models, row alignment and native workers.
#' @name session-management
NULL

# Per-login owner-local model, alignment and worker state. DSLite can host
# several owners in one R process, so each server's evaluation environment
# supplies its own storage. A normal Rserve login has its own R process.
.mpc_sessions <- new.env(parent = emptyenv())

#' Resolve the per-server session-storage environment
#'
#' Reuse storage attached to the DataSHIELD evaluation environment. For DSLite,
#' attach new storage only to its tagged server environment. Otherwise use the
#' package environment, isolated by the Rserve process for this login.
#' @keywords internal
.session_storage <- function() {
  # Reuse the storage already attached to an enclosing evaluation frame.
  for (i in 2L:20L) {
    pf <- tryCatch(parent.frame(i), error = function(e) NULL)
    if (!is.environment(pf)) next
    if (exists(".dsvert_sessions", envir = pf, inherits = FALSE))
      return(get(".dsvert_sessions", envir = pf, inherits = FALSE))
  }
  ## First contact -- locate the DSI eval-envir frame and tag ONLY
  ## that one. The DSLite eval-envir frame is identifiable by its
  ## `name` attribute set to `"DSLiteEnv_<sid>"` (DSLiteServer$newSession
  ## tags every per-server session env this way). For real Opal /
  ## Rserve, no such attribute exists -- the per-DSI-session eval env
  ## is the global env of the Rserve worker; we tag it directly.
  storage <- new.env(parent = emptyenv())
  tagged_at <- NULL
  for (i in 2L:20L) {
    pf <- tryCatch(parent.frame(i), error = function(e) NULL)
    if (!is.environment(pf)) next
    nm <- attr(pf, "name", exact = TRUE)
    is_dslite <- !is.null(nm) && nzchar(nm) && grepl("^DSLiteEnv_", nm)
    if (is_dslite && !environmentIsLocked(pf)) {
      tryCatch({
        assign(".dsvert_sessions", storage, envir = pf)
        tagged_at <- pf
        break  # tag ONLY the DSLite per-server session env
      }, error = function(e) NULL)
    }
  }
  if (!is.null(tagged_at)) return(storage)
  ## Real Opal / Rserve: no DSLiteEnv_ marker. Fall back to the
  ## package-level `.mpc_sessions` (each DSI session has its own
  ## Rserve worker process, so the package-level env is naturally
  ## per-session and the original semantics apply).
  .mpc_sessions
}

#' Validate a session identifier
#'
#' @param session_id Character. Session identifier (UUID).
#' @return \code{TRUE} invisibly, or an error for an unsafe identifier.
#' @keywords internal
.validate_session_id <- function(session_id) {
  if (is.null(session_id)) {
    stop("session_id is required for all protocol operations", call. = FALSE)
  }
  if (!is.character(session_id) || length(session_id) != 1L) {
    stop("session_id must be a single character string", call. = FALSE)
  }
  if (is.na(session_id) || !nzchar(session_id)) {
    stop("session_id is required for all protocol operations", call. = FALSE)
  }
  if (nchar(session_id, type = "bytes") > 128L ||
      session_id %in% c(".", "..") ||
      !grepl("^[A-Za-z0-9._-]+$", session_id)) {
    stop(
      "Invalid session_id: use 1-128 letters, digits, dots, underscores or hyphens",
      call. = FALSE
    )
  }
  invisible(TRUE)
}

#' Remove a session and all its state
#' @param session_id Character. Session to clean up.
#' @return TRUE (invisible)
#' @keywords internal
.cleanup_session <- function(session_id) {
  if (!is.null(session_id)) {
    .validate_session_id(session_id)
    storage <- .session_storage()
    s <- storage[[session_id]]
    if (!is.null(s)) {
      rm(list = ls(s, all.names = TRUE), envir = s)
    }
    if (exists(session_id, envir = storage))
      rm(list = session_id, envir = storage)
  }
  if (!length(ls(.session_storage()))) .dsvert_mpc_worker_stop(.session_storage())
  gc(verbose = FALSE)
  invisible(TRUE)
}

# Null-coalescing operator
`%||%` <- function(x, y) if (is.null(x)) y else x
