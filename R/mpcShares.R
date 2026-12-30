# Internal helpers; neither is a registered DataSHIELD method. Scope always comes
# from the server session environment, never from an analyst supplied handle.
.dsvert_share_request <- function(ss, action, ...) {
  if (!is.environment(ss) || is.null(ss$.session_id)) stop("Missing resident share session", call. = FALSE)
  .callMpcTool("session-share", c(list(scope = ss$.session_id, action = action), list(...)))
}
.dsvert_share_close <- function(ss, storage = .session_storage()) {
  if (is.environment(storage$.runtime_worker) &&
      isTRUE(storage$.runtime_worker$resident_seen) &&
      !isTRUE(storage$.runtime_failed))
    tryCatch(.dsvert_share_request(ss, "close"), error = function(e) NULL)
  invisible(NULL)
}
