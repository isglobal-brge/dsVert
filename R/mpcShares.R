# Internal helpers; none is a registered DataSHIELD method. Scope always comes
# from the server session environment, never from an analyst supplied handle.
.dsvert_share_handle <- function(value) {
  is.character(value) && length(value) == 1L && !is.na(value) && startsWith(value, "dsvh1_")
}
.dsvert_share_request <- function(ss, action, ...) {
  if (!is.environment(ss) || is.null(ss$.session_id)) stop("Missing resident share session", call. = FALSE)
  .callMpcTool("session-share", c(list(scope = ss$.session_id, action = action), list(...)))
}
.dsvert_share_call <- function(ss, command, input_data) {
  # Empty command arguments are an object, not a binary array (e.g. OT setup).
  if (is.list(input_data) && !length(input_data)) names(input_data) <- character()
  .dsvert_share_request(ss, "call", command = command, arguments = input_data)
}
.dsvert_share_import <- function(ss, value) {
  if (.dsvert_share_handle(value)) return(value)
  .dsvert_share_request(ss, "put", data = .base64url_to_base64(value))$handle
}
.dsvert_share_info <- function(ss, value) {
  if (.dsvert_share_handle(value)) return(.dsvert_share_request(ss, "info", handle = value))
  raw <- jsonlite::base64_dec(.base64url_to_base64(value))
  list(bytes = length(raw), sha256 = digest::digest(raw, algo = "sha256", serialize = FALSE))
}
.dsvert_share_seal <- function(ss, value, recipient_pk, text = FALSE) {
  .dsvert_share_request(ss, "seal", handle = .dsvert_share_import(ss, value),
    recipient_pk = .base64url_to_base64(recipient_pk), text = isTRUE(text))$sealed
}
.dsvert_share_open <- function(ss, sealed, recipient_sk, text = FALSE) {
  .dsvert_share_request(ss, "open", sealed = .base64url_to_base64(sealed),
    recipient_sk = recipient_sk, text = isTRUE(text))$handle
}
.dsvert_share_slice <- function(ss, value, offset, count) {
  .dsvert_share_request(ss, "slice", handle = .dsvert_share_import(ss, value),
    offset = as.integer(offset), count = as.integer(count))$handle
}
.dsvert_share_concat <- function(ss, values) {
  handles <- lapply(values, function(x) .dsvert_share_import(ss, x))
  .dsvert_share_request(ss, "concat", handles = unname(handles))$handle
}
.dsvert_share_drop <- function(ss, values) {
  handles <- unique(unlist(values, use.names = FALSE))
  handles <- handles[vapply(handles, .dsvert_share_handle, logical(1L))]
  if (length(handles)) .dsvert_share_request(ss, "drop", handles = as.list(handles))
  invisible(NULL)
}
.dsvert_share_seal_bundle <- function(ss, values, recipient_pk) {
  .dsvert_share_request(ss, "seal-bundle", bundle = values,
    recipient_pk = .base64url_to_base64(recipient_pk))$sealed
}
.dsvert_share_open_bundle <- function(ss, sealed, recipient_sk) {
  .dsvert_share_request(ss, "open-bundle", sealed = .base64url_to_base64(sealed),
    recipient_sk = recipient_sk)$bundle
}
.dsvert_share_close <- function(ss, storage = .session_storage()) {
  if (is.environment(storage$.runtime_worker) &&
      isTRUE(storage$.runtime_worker$resident_seen) &&
      !isTRUE(storage$.runtime_failed))
    tryCatch(.dsvert_share_request(ss, "close"), error = function(e) NULL)
  invisible(NULL)
}
