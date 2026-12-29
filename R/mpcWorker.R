# One bounded local channel per DataSHIELD login. The worker never writes shares
# to stdout or disk. Closing the channel destroys the worker's request state.
.dsvert_mpc_worker_close <- function(worker) {
  if (!is.environment(worker)) return(invisible(NULL))
  connection <- worker$connection
  worker$connection <- NULL
  if (!is.null(connection)) try(close(connection), silent = TRUE)
  process <- worker$process
  worker$process <- NULL
  if (!is.null(process)) try(process$kill(), silent = TRUE)
  invisible(NULL)
}

.dsvert_mpc_worker_stop <- function(owner) {
  worker <- owner$.runtime_worker
  owner$.runtime_worker <- NULL
  .dsvert_mpc_worker_close(worker)
  invisible(NULL)
}

.dsvert_mpc_worker_start <- function(owner, binary) {
  .dsvert_mpc_worker_stop(owner)
  worker <- new.env(parent = emptyenv())
  worker$process <- processx::process$new(binary, "session-worker",
    stdin = "|", stdout = "|", stderr = "|", cleanup = TRUE,
    cleanup_tree = TRUE)
  completed <- FALSE
  on.exit(if (!completed) .dsvert_mpc_worker_close(worker), add = TRUE)
  worker$process$poll_io(10000L)
  line <- worker$process$read_output_lines(n = 1L)
  announcement <- tryCatch(jsonlite::fromJSON(line), error = function(e) NULL)
  if (!is.list(announcement) || !identical(sort(names(announcement)), c("port", "token")) ||
      !is.numeric(announcement$port) || length(announcement$port) != 1L ||
      !is.finite(announcement$port) || announcement$port < 1L ||
      announcement$port > 65535L || !is.character(announcement$token) ||
      length(announcement$token) != 1L ||
      !grepl("^[0-9a-f]{64}$", announcement$token)) {
    stop("Cannot initialize the private runtime channel", call. = FALSE)
  }
  worker$connection <- socketConnection(host = "127.0.0.1", port = announcement$port,
    open = "a+b", blocking = TRUE, timeout = 1200)
  secret <- as.raw(strtoi(substring(announcement$token,
    seq.int(1L,63L,2L), seq.int(2L,64L,2L)),16L))
  writeBin(secret, worker$connection); flush(worker$connection)
  secret[] <- as.raw(0L)
  worker$binary <- .dsvert_mpc_binary_identity(binary)
  reg.finalizer(worker, .dsvert_mpc_worker_close, onexit = TRUE)
  owner$.runtime_worker <- worker
  completed <- TRUE
  worker
}

.dsvert_mpc_worker_call <- function(binary, command, input_data, simplify_output) {
  owner <- .session_storage()
  if (isTRUE(owner$.runtime_failed))
    stop("Runtime share state was lost; create a fresh DataSHIELD login and restart the analysis", call. = FALSE)
  worker <- owner$.runtime_worker
  identity <- .dsvert_mpc_binary_identity(binary)
  if (!is.environment(worker) || !isTRUE(worker$process$is_alive()) ||
      !identical(worker$binary, identity)) {
    if (is.environment(worker) && isTRUE(worker$resident_seen)) {
      owner$.runtime_failed <- TRUE
      .dsvert_mpc_worker_stop(owner)
      stop("Runtime share state was lost; create a fresh DataSHIELD login and restart the analysis", call. = FALSE)
    }
    worker <- .dsvert_mpc_worker_start(owner, binary)
  }
  if (command %in% c("session-share", "trust", "federation", "alignment", "cross", "chain")) worker$resident_seen <- TRUE
  success <- FALSE
  on.exit(if (!success) {
    if (isTRUE(worker$resident_seen)) owner$.runtime_failed <- TRUE
    .dsvert_mpc_worker_stop(owner)
  }, add = TRUE)
  if (command %in% c("federation", "alignment", "cross", "chain")) {
    level <- .vert_privacy_level()
    if (!is.null(worker$privacy_level) && !identical(level, worker$privacy_level))
      stop("datashield.privacyControlLevel changed during this login; start a fresh DataSHIELD login and alignment", call. = FALSE)
    worker$privacy_level <- level
    if (identical(command, "federation") && identical(input_data$Action, "hello"))
      input_data$PrivacyLevel <- level
  }
  request <- .dsvert_binary_encode(list(command = command, data = input_data))
  if (!length(request) || length(request) > 256 * 1024^2) {
    stop("Runtime request exceeds the frame limit", call. = FALSE)
  }
  prefix <- writeBin(as.integer(length(request)), raw(), size = 4L, endian = "big")
  writeBin(c(prefix, request), worker$connection); flush(worker$connection)
  count <- readBin(worker$connection, integer(), n = 1L, size = 4L, endian = "big")
  if (length(count) != 1L || count < 1L || count > 256 * 1024^2) {
    stop("Runtime returned an invalid response frame", call. = FALSE)
  }
  response <- readBin(worker$connection, raw(), n = count)
  if (length(response) != count) stop("Runtime response was truncated", call. = FALSE)
  value <- .dsvert_binary_decode(response, simplify = simplify_output)
  request[] <- as.raw(0L); response[] <- as.raw(0L)
  if (!is.list(value) || !is.null(value$error)) {
    # This planner error depends only on the supplied public numeric bounds.
    # Keep its classification identical across persistent and one-shot calls.
    if (is.list(value) && identical(command, "exact-gc-plan-mul") &&
        identical(value$error, "exact-gc multiplication planning failed")) {
      stop("exact-gc multiplication planning failed", call. = FALSE)
    }
    if (command %in% c("service-key", "trust", "federation", "alignment", "cross", "chain") && is.character(value$error))
      stop(value$error, call. = FALSE)
    stop("Runtime command failed", call. = FALSE)
  }
  success <- TRUE
  value
}
