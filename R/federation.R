.vert_decode <- function(value) {
  tryCatch(jsonlite::fromJSON(rawToChar(jsonlite::base64_dec(
    .base64url_to_base64(value))), simplifyVector = FALSE),
    error = function(e) stop("Invalid alignment message", call. = FALSE))
}

vertHelloDS <- function(data, id, session) {
  if (!is.character(data) || length(data)!=1L || is.na(data) ||
      !is.character(id) || length(id)!=1L || is.na(id) ||
      !nzchar(data) || !nzchar(id)) stop("Supply a table and an identifier column", call.=FALSE)
  .callMpcTool("federation", list(Action="hello", Root=.dsvert_state_root(),
    Session=session, Data=data, ID=id))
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
  .callMpcTool("federation", list(Action="close", Session=session))
}
