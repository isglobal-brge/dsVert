#' Prepare private group sums using integer selectors
#' @param source_key Source row-share vector.
#' @param output_key Destination aggregate-share vector.
#' @param start,count Consecutive groups in this bounded batch.
#' @param operation_id Fresh OT transcript identifier.
#' @param session_id MPC session.
#' @return Public dimensions and the membership-owner role.
#' @export
dsvertGroupSumPrepareDS <- function(source_key, output_key, start, count, operation_id, session_id) {
  ss <- .S(session_id); meta <- dsvertGroupInfoDS(session_id)
  n <- meta$n; ng <- length(meta$sizes); ring <- meta$ring
  operation_id <- .dsvert_typed_blob_storage_name(operation_id,"group sum operation")
  source_key <- .exact_gc_vecmul_validate_slot(source_key, "group sum source")
  output_key <- .exact_gc_vecmul_validate_slot(output_key, "group sum destination")
  if (identical(source_key, output_key)) stop("A group sum needs a distinct destination", call. = FALSE)
  start <- as.integer(.exact_gc_integer(start, "group sum start", 1, ng))
  block <- max(1L, min(16L, floor(65536 / n)))
  count <- as.integer(.exact_gc_integer(count, "group sum count", 1, min(block, ng-start+1L)))
  if ((start-1L) %% block || count != min(block, ng-start+1L) || n*count > 65536L)
    stop("A group sum must cover every group in order", call. = FALSE)
  width <- if (ring == 127L) 16L else 8L
  source <- .exact_gc_validate_residue_records(ss[[source_key]], ring, n, "group sum input")
  binding <- list(source_key=source_key, output_key=output_key, n=n, sizes=meta$sizes,
    ring=ring, digest=.exact_gc_vecmul_value_digest(ss[[source_key]]),
    previous_digest=.exact_gc_vecmul_value_digest(ss[[output_key]]))
  batch <- ss$.group_sum_batch
  if (is.null(batch) && start == 1L) batch <- list(binding=binding, bytes=raw())
  if (is.null(batch) || !identical(batch$binding,binding) ||
      length(batch$bytes) != (start-1L)*width)
    stop("The group-sum snapshot or order changed", call. = FALSE)
  encode <- function(value) gsub("[\r\n]", "", jsonlite::base64_enc(value))
  groups <- ss$.group_design_rows
  owner <- !is.null(groups)
  local <- raw(count*width)
  if (owner) {
    if (length(groups) != ng || !identical(as.integer(lengths(groups)),meta$sizes) ||
        !identical(sort(as.integer(unlist(groups,use.names=FALSE))),seq_len(n)))
      stop("Invalid private group membership",call.=FALSE)
    selectors <- raw(count*n*width)
    for (j in seq_len(count)) {
      rows <- groups[[start+j-1L]]
      selectors[((j-1L)*n + rows-1L)*width+1L] <- as.raw(1L)
      index <- unlist(lapply(rows,function(i) seq.int((i-1L)*width+1L,i*width)),use.names=FALSE)
      value <- .callMpcTool("k2-fp-sum",list(fp_data=encode(source[index]),ring=paste0("ring",ring)))$sum_fp
      local[seq.int((j-1L)*width+1L,j*width)] <- jsonlite::base64_dec(value)
    }
    ss$.__group_choices <- encode(selectors)
  } else ss$.__group_inputs <- encode(rep(source,count))
  ss$.group_sum_batch <- batch
  ss$.group_sum_work <- list(binding=binding,start=start,count=count,local=encode(local),
    owner=owner,operation=operation_id,operand_digest=.exact_gc_vecmul_value_digest(
      ss[[if(owner)".__group_choices" else ".__group_inputs"]]))
  list(n=n,n_groups=ng,owner=owner,ring=ring)
}

#' Commit a complete private group-sum batch
#' @param session_id MPC session.
#' @return Completion acknowledgement.
#' @export
dsvertGroupSumCommitDS <- function(session_id) {
  ss <- .S(session_id); work <- ss$.group_sum_work; batch <- ss$.group_sum_batch
  if (!is.list(work) || !is.list(batch) || !identical(work$binding,batch$binding))
    stop("Group sums were not prepared",call.=FALSE)
  if (!isTRUE(work$complete) || !identical(work$output_digest,
      .exact_gc_vecmul_value_digest(ss$.__group_cross)))
    stop("The group-sum product is not authenticated",call.=FALSE)
  b <- work$binding; n <- b$n; count <- work$count
  width <- if (b$ring == 127L) 16L else 8L
  if (!identical(b$digest,.exact_gc_vecmul_value_digest(ss[[b$source_key]])) ||
      !identical(b$previous_digest,.exact_gc_vecmul_value_digest(ss[[b$output_key]])) ||
      length(batch$bytes) != (work$start-1L)*width)
    stop("The group-sum snapshot changed before commit",call.=FALSE)
  cross <- .exact_gc_validate_residue_records(ss$.__group_cross,b$ring,n*count,"group sum products")
  encode <- function(value) gsub("[\r\n]", "", jsonlite::base64_enc(value))
  sums <- lapply(seq_len(count),function(j) {
    chunk <- cross[seq.int((j-1L)*n*width+1L,j*n*width)]
    value <- .callMpcTool("k2-fp-sum",list(fp_data=encode(chunk),ring=paste0("ring",b$ring)))$sum_fp
    jsonlite::base64_dec(value)
  })
  block <- .callMpcTool("k2-fp-add",list(a=encode(do.call(c,sums)),b=work$local,
    ring=paste0("ring",b$ring)))$result
  batch$bytes <- c(batch$bytes,jsonlite::base64_dec(block))
  complete <- work$start+count-1L == length(b$sizes)
  if (complete) {
    ss[[b$output_key]] <- encode(batch$bytes)
    ss$.group_sum_outputs[[b$output_key]] <- list(sizes=b$sizes,ring=b$ring,
      digest=.exact_gc_vecmul_value_digest(ss[[b$output_key]]))
    ss$.group_sum_batch <- NULL
  } else ss$.group_sum_batch <- batch
  ss$.group_sum_work <- ss$.__group_choices <- ss$.__group_inputs <- ss$.__group_cross <- NULL
  list(stored=TRUE,complete=complete)
}

#' Release a validated vector of group aggregate shares
#' @param source_key Complete group-sum vector produced by this protocol.
#' @param retain_key Optional slot to retain the same aggregate shares.
#' @param session_id MPC session.
#' @return Aggregate shares and guarded group sizes.
#' @export
dsvertGroupSumResultDS <- function(source_key, retain_key = NULL, session_id) {
  ss <- .S(session_id); proof <- ss$.group_sum_outputs[[source_key]]
  if (!is.list(proof) || !identical(proof$digest,.exact_gc_vecmul_value_digest(ss[[source_key]])))
    stop("Group aggregate authorization is unavailable",call.=FALSE)
  .dsvert_guard_cluster_sizes(proof$sizes)
  .exact_gc_validate_residue_records(ss[[source_key]],proof$ring,length(proof$sizes),"group sums")
  if (!is.null(retain_key)) {
    retain_key <- .exact_gc_vecmul_validate_slot(retain_key,"retained group sums")
    ss[[retain_key]] <- ss[[source_key]]
  }
  list(share=ss[[source_key]],sizes=proof$sizes,ring=proof$ring)
}

# Bind the shared aggregate to the actual OT producer and its prepared operand.
.dsvert_group_sum_operand <- function(ss, owner, operation, key, n, ring) {
  work <- ss$.group_sum_work
  expected <- if (owner) ".__group_choices" else ".__group_inputs"
  if (!is.list(work) || !identical(work$owner,owner) ||
      !identical(work$operation,operation) || !identical(key,expected) ||
      n != work$binding$n*work$count || ring != work$binding$ring ||
      !identical(work$operand_digest,.exact_gc_vecmul_value_digest(ss[[key]])))
    stop("The group-sum OT operand changed",call.=FALSE)
  invisible(TRUE)
}
.dsvert_group_sum_product <- function(ss, value) {
  work <- ss$.group_sum_work
  work$output_digest <- .exact_gc_vecmul_value_digest(value)
  work$complete <- TRUE
  ss$.group_sum_work <- work
  invisible(NULL)
}
