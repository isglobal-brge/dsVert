.vert_decode <- function(value) {
  tryCatch(jsonlite::fromJSON(rawToChar(jsonlite::base64_dec(
    .base64url_to_base64(value))), simplifyVector = FALSE),
    error = function(e) stop("Invalid alignment message", call. = FALSE))
}

.vert_privacy_level <- function() {
  level <- getOption("datashield.privacyControlLevel",
    getOption("default.datashield.privacyControlLevel", "banana"))
  if (!is.character(level) || length(level) != 1L || is.na(level) ||
      !level %in% c("permissive", "avocado", "banana", "carrot", "non-permissive"))
    stop("Invalid datashield.privacyControlLevel; ask the server administrator to configure it", call. = FALSE)
  unname(level)
}

vertHelloDS <- function(data, id, session) {
  if (!is.character(data) || length(data)!=1L || is.na(data) ||
      !is.character(id) || length(id)!=1L || is.na(id) ||
      !nzchar(data) || !nzchar(id)) stop("Supply a table and an identifier column", call.=FALSE)
  .validate_session_id(session)
  owner <- .session_storage()
  if (is.null(owner$.align)) owner$.align <- new.env(parent=emptyenv())
  value <- .callMpcTool("federation", list(Action="hello", Root=.dsvert_state_root(),
    Session=session, Data=data, ID=id, PrivacyLevel=.vert_privacy_level()))
  owner$.align[[session]] <- list(data=data, id=id)
  value
}

vertBindDS <- function(session, hellos, plan) {
  .callMpcTool("federation", list(Action="bind", Session=session,
    Hellos=.vert_decode(hellos), Plan=plan))
}

vertConfirmDS <- function(session, messages) {
  .callMpcTool("federation", list(Action="confirm", Session=session,
    Messages=.vert_decode(messages)))
}

vertCloseDS <- function(session) {
  owner <- .session_storage()
  if (is.environment(owner$.align)) owner$.align[[session]] <- NULL
  .callMpcTool("federation", list(Action="close", Session=session))
}
