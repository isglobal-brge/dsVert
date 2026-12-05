#' @title Scale a private Ring127 vector by a public power of two
#' @description A checked arithmetic right shift keeps its result shared.
#'   Public scaling by a reciprocal power of two needs no multiplication OT.
#' @param source_key,output_key Input and destination share slots.
#' @param shift Positive number of bits to shift.
#' @param offset Zero-based slice offset.
#' @param count Number of records in this slice.
#' @param total_n Length of the complete input vector.
#' @param operation_id Fresh authenticated operation identifier.
#' @param session_id MPC session.
#' @return An authenticated worker contract or a commit acknowledgement.
#' @export
exactGCPublicShiftStartDS <- function(source_key, output_key, shift, offset,
                                    count, total_n, operation_id, session_id) {
  ss <- .S(session_id)
  source_key <- .exact_gc_vecmul_validate_slot(source_key, "shift source")
  output_key <- .exact_gc_vecmul_validate_slot(output_key, "shift destination")
  if (identical(source_key, output_key)) stop("A shift needs a distinct destination", call. = FALSE)
  operation_id <- .dsvert_relay_validate_operation_id(operation_id)
  shift <- as.integer(.exact_gc_integer(shift, "shift", 1, 50))
  total_n <- as.integer(.exact_gc_integer(total_n, "shift input length", 1, 2^31 - 1))
  offset <- as.integer(.exact_gc_integer(offset, "shift offset", 0, total_n - 1L))
  count <- as.integer(.exact_gc_integer(count, "shift count", 1, min(1024, total_n - offset)))
  bytes <- .exact_gc_validate_residue_records(ss[[source_key]], 127L, total_n, "shift input")
  previous <- ss[[output_key]]
  if (offset > 0L) .exact_gc_validate_residue_records(previous, 127L, offset, "shift prefix")
  producer <- "ring127.public-shift.v1"
  purpose <- paste0(producer, ".", digest::digest(paste(source_key, output_key,
    shift, offset, count, total_n, sep = "|"), algo = "sha256", serialize = FALSE))
  context <- list(source_key = source_key, output_key = output_key, purpose = purpose,
    source_digest = .exact_gc_vecmul_value_digest(ss[[source_key]]),
    previous_digest = .exact_gc_vecmul_value_digest(previous),
    shift = shift, offset = offset, count = count)
  existing <- ss$.public_shift_operations[[operation_id]]
  if (!is.null(existing) && !identical(existing, context))
    stop("A public shift cannot change its bound inputs", call. = FALSE)
  tag <- sub("^op_", "", operation_id)
  source <- paste0("exact_gc_in_", tag); output <- paste0("exact_gc_out_", tag)
  records <- bytes[seq.int(offset * 16L + 1L, (offset + count) * 16L)]
  share <- gsub("[\r\n]", "", jsonlite::base64_enc(records))
  .exact_gc_stage_share(ss, source, share, 127L, count, producer,
    "truncate-floor", purpose, shift, "ring-share")
  ss$.public_shift_operations[[operation_id]] <- context
  .exact_gc_init_impl(ss, session_id, operation_id, .DSVERT_EXACT_GC_CAPABILITY,
    source, output, "truncate-floor", 127L, shift, count, purpose)
}

#' @rdname exactGCPublicShiftStartDS
#' @export
exactGCPublicShiftCommitDS <- function(operation_id, session_id) {
  ss <- .S(session_id)
  context <- ss$.public_shift_operations[[operation_id]]
  if (is.null(context) ||
      !identical(context$source_digest, .exact_gc_vecmul_value_digest(ss[[context$source_key]])) ||
      !identical(context$previous_digest, .exact_gc_vecmul_value_digest(ss[[context$output_key]])))
    stop("The public-shift snapshot changed before commit", call. = FALSE)
  tag <- sub("^op_", "", operation_id); purpose <- context$purpose
  output <- .exact_gc_consume_output(ss, paste0("exact_gc_out_", tag), operation_id,
    "ring-share", "truncate-floor", purpose, 127L, context$shift, context$count, "ring127.public-shift.v1")
  bytes <- jsonlite::base64_dec(output$share)
  if (context$offset > 0L)
    bytes <- c(jsonlite::base64_dec(ss[[context$output_key]]), bytes)
  ss[[context$output_key]] <- gsub("[\r\n]", "", jsonlite::base64_enc(bytes))
  ss$.public_shift_operations[[operation_id]] <- NULL
  list(stored = TRUE, length = context$offset + context$count)
}
