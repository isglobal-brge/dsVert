.exact_gc_ops <- function(ss) {
    if (!is.environment(ss$.exact_gc_ops)) {
        ss$.exact_gc_ops <- new.env(parent = emptyenv())
    }
    ss$.exact_gc_ops
}

.exact_gc_private_file <- function(path, bytes = raw(0)) {
    con <- file(path, "wb")
    on.exit(close(con), add = TRUE)
    if (length(bytes))
        writeBin(bytes, con)
    flush(con)
    Sys.chmod(path, mode = "0600")
    invisible(path)
}

.exact_gc_release_source <- function(ss, state) {
    source <- ss$.exact_gc_inputs[[state$source_key]]
    if (!is.null(source) && identical(source$claimed_by, state$operation_id)) {
        source$claimed_by <- NULL
        ss$.exact_gc_inputs[[state$source_key]] <- source
    }
    invisible(NULL)
}

.exact_gc_abort_state <- function(ss, state, release_source = TRUE, abort_complete = FALSE) {
    if (is.null(state) || (identical(state$status, "complete") && !isTRUE(abort_complete))) {
        return(invisible(TRUE))
    }
    if (!is.null(state$spool) && dir.exists(state$spool)) {
        tryCatch(.exact_gc_private_file(file.path(state$spool, "abort"), charToRaw("1")), error = function(e) NULL)
    }
    if (!is.null(state$process) && inherits(state$process, "process")) {
        tryCatch(state$process$kill(), error = function(e) NULL)
        tryCatch(state$process$wait(timeout = 1000), error = function(e) NULL)
    }
    if (isTRUE(release_source))
        .exact_gc_release_source(ss, state)
    if (!is.null(ss$.exact_gc_outputs))
        ss$.exact_gc_outputs[[state$output_key]] <- NULL
    if (!is.null(state$spool) && dir.exists(state$spool)) {
        unlink(state$spool, recursive = TRUE)
    }
    state$worker_heartbeat_key <- raw(0)
    state$resource_reservation_bytes <- 0
    state$status <- "aborted"
    invisible(TRUE)
}

.exact_gc_abort_all <- function(ss) {
    if (!is.environment(ss) || !is.environment(ss$.exact_gc_ops)) {
        return(invisible(TRUE))
    }
    for (operation_id in ls(ss$.exact_gc_ops, all.names = TRUE)) {
        state <- ss$.exact_gc_ops[[operation_id]]
        tryCatch(.exact_gc_abort_state(ss, state), error = function(e) NULL)
    }
    invisible(TRUE)
}

