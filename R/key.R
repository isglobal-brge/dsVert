# Public discovery never loads private bytes into the R session.
vertKeyDS <- function() {
  value <- .callMpcTool("service-key", list(root = .dsvert_state_root()))
  list(key = value$key, replaced = value$replaced,
       storage = "The key lives in the service's private folder. Keep its volume when replacing the container; this session cannot verify whether the volume has a persistent name.")
}

.pin_trusted <- function() {
  owner <- .session_storage()
  value <- if(isTRUE(owner$.trust_pinned)) character() else getOption("dsvert.trusted", character())
  if (!is.character(value) || anyNA(value))
    stop("dsvert.trusted must contain public keys as text or a character vector", call. = FALSE)
  result <- .callMpcTool("trust", list(values = unname(as.list(value))))
  owner$.trust_pinned <- TRUE
  result
}

vertTrustedDS <- function() .pin_trusted()$keys
