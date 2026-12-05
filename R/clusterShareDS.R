#' Share private cluster indicators with a computation peer
#' @param data_name Aligned data frame.
#' @param cluster_col Cluster column.
#' @param peer_pk Authenticated peer transport key.
#' @param session_id MPC session.
#' @return Encrypted additive shares and guarded group sizes.
#' @noRd
dsvertClusterIDsBroadcastDS <- function(data_name, cluster_col, peer_pk, session_id = NULL) {
  data <- .resolveData(data_name, parent.frame(), session_id)
  if (!is.data.frame(data) || !cluster_col %in% names(data)) stop("Cluster column is unavailable", call. = FALSE)
  ss <- .S(session_id)
  ring <- as.integer(ss$k2_ring %||% 63L)
  result <- .dsvert_group_design_share(data, cluster_col, NULL, peer_pk, session_id, ring)
  # The owner's membership is used only by local aggregate methods.
  ss$dsvert_cluster_ids <- as.integer(factor(data[[cluster_col]]))
  ss$dsvert_cluster_n <- length(result$sizes)
  list(peer_blob = result$peer_blob, n_clusters = length(result$sizes), sizes = result$sizes)
}

#' Receive private cluster-indicator shares
#' @param session_id MPC session.
#' @return An acknowledgement without cluster membership.
#' @noRd
dsvertClusterIDsReceiveDS <- function(session_id = NULL) {
  .dsvert_group_design_receive(session_id, "dsvert_cluster_ids_blob")
}

# Private AR1 order and oblivious share transformations.
dsvertGEEAR1OrderBroadcastDS <- function(data_name, cluster_col, order_col,
                                         peer_pk, session_id = NULL) {
  if (is.null(session_id) || !nzchar(session_id)) {
    stop("session_id required", call. = FALSE)
  }
  .validate_data_name(data_name)
  data <- get(data_name, envir = parent.frame())
  if (!is.data.frame(data)) stop("not a data frame", call. = FALSE)
  if (!cluster_col %in% names(data)) {
    stop("cluster_col not found", call. = FALSE)
  }
  if (!order_col %in% names(data)) {
    stop("order_col not found", call. = FALSE)
  }
  ids <- data[[cluster_col]]
  ord <- data[[order_col]]
  if (anyNA(ids)) stop("cluster_col contains missing values", call. = FALSE)
  if (anyNA(ord)) stop("order_col contains missing values", call. = FALSE)
  lvls <- sort(unique(ids))
  ids_int <- as.integer(match(ids, lvls))
  sizes <- tabulate(ids_int, nbins = length(lvls))
  .dsvert_guard_cluster_sizes(sizes, "AR1 order broadcast")

  n <- length(ids_int)
  next_index <- integer(n)
  prev_index <- integer(n)
  for (ci in seq_along(lvls)) {
    ix <- which(ids_int == ci)
    if (any(duplicated(ord[ix]))) {
      stop("order_col has ties within at least one cluster", call. = FALSE)
    }
    ix_ordered <- ix[order(ord[ix])]
    if (length(ix_ordered) > 1L) {
      from <- ix_ordered[-length(ix_ordered)]
      to <- ix_ordered[-1L]
      next_index[from] <- to
      prev_index[to] <- from
    }
  }

  ss <- .S(session_id)
  .dsvert_validate_recipient_pk(peer_pk, ss, "peer")
  ss$dsvert_gee_ar1_next_index <- next_index
  ss$dsvert_gee_ar1_prev_index <- prev_index
  ss$dsvert_gee_ar1_n <- as.integer(n)
  ss$dsvert_gee_ar1_n_clusters <- as.integer(length(lvls))
  ss$dsvert_gee_ar1_n_pairs <- as.integer(sum(next_index > 0L))
  ss$dsvert_gee_ar1_max_lag <- as.integer(max(sizes) - 1L)

  ss$dsvert_gee_ar1_owner <- TRUE
  list(n = n, n_clusters = length(lvls),
       n_pairs = sum(next_index > 0L), max_lag = max(sizes) - 1L)
}

# Only public dimensions are installed on the peer. The order never leaves its owner.
dsvertGEEAR1OrderReceiveDS <- function(n, n_clusters, n_pairs, max_lag,
                                       session_id = NULL) {
  ss <- .S(session_id)
  dims <- c(n, n_clusters, n_pairs, max_lag)
  if (length(dims) != 4L || anyNA(dims) || any(!is.finite(dims)) ||
      any(dims != floor(dims)) || any(dims < 0) || n < 1 ||
      n_clusters < 1 || n_pairs != n - n_clusters || max_lag >= n ||
      (!is.null(ss$k2_x_n) && ss$k2_x_n != n))
    stop("Invalid AR1 dimensions", call. = FALSE)
  if (isTRUE(ss$dsvert_gee_ar1_owner)) stop("Cannot replace the order owner", call. = FALSE)
  ss$dsvert_gee_ar1_owner <- FALSE
  ss$dsvert_gee_ar1_n <- as.integer(n)
  ss$dsvert_gee_ar1_n_clusters <- as.integer(n_clusters)
  ss$dsvert_gee_ar1_n_pairs <- as.integer(n_pairs)
  ss$dsvert_gee_ar1_max_lag <- as.integer(max_lag)
  list(stored = TRUE)
}


.dsvert_ar1_decode_share <- function(x) {
  tryCatch(jsonlite::base64_dec(x),
           error = function(e) jsonlite::base64_dec(.base64url_to_base64(x)))
}

# Prepare one bounded block of an oblivious linear transformation. The owner
# supplies one-hot selectors as private integer operands; the peer supplies
# its share vector. IKNP returns fresh additive product shares to both peers.
dsvertGEEAR1TransformShareDS <- function(source_key, output_key, transform,
    start = 1L, count = 1L, session_id = NULL, frac_bits = 20L, ring = 63L,
    operation_id) {
  ss <- .S(session_id); n <- ss$dsvert_gee_ar1_n
  transform <- match.arg(transform, c("lead", "lag", "nonlast", "nonfirst", "interior"))
  ring <- as.integer(ring)
  if (!ring %in% c(63L,127L) || is.null(n) ||
      !is.character(source_key) || length(source_key) != 1L ||
      !is.character(output_key) || length(output_key) != 1L ||
      !nzchar(source_key) || !nzchar(output_key)) stop("Invalid AR1 transformation", call. = FALSE)
  if (identical(source_key, output_key)) stop("AR1 destination must differ from its source", call. = FALSE)
  source_key <- .exact_gc_vecmul_validate_slot(source_key, "AR1 source")
  output_key <- .exact_gc_vecmul_validate_slot(output_key, "AR1 destination")
  operation_id <- .dsvert_typed_blob_storage_name(operation_id, "AR1 operation")
  shape <- c(start,count)
  block <- max(1L, min(16L, floor(65536 / n)))
  if (length(shape) != 2L || anyNA(shape) || any(!is.finite(shape)) ||
      any(shape != floor(shape)) || start < 1 || count < 1 ||
      start + count - 1 > n || count*n > 65536L ||
      (start - 1L) %% block || count != min(block, n - start + 1L))
    stop("Invalid AR1 block dimensions", call. = FALSE)
  bytes <- if (ring == 127L) 16L else 8L
  source <- .exact_gc_validate_residue_records(ss[[source_key]], ring, n, "AR1 source")
  binding <- list(source_key = source_key, output_key = output_key,
    transform = transform, n = n, ring = ring,
    source_digest = .exact_gc_vecmul_value_digest(ss[[source_key]]),
    destination_digest = .exact_gc_vecmul_value_digest(ss[[output_key]]))
  batch <- ss$.ar1_transform_batch
  if (is.null(batch) && start == 1L) batch <- list(binding = binding, bytes = raw())
  if (is.null(batch) || !identical(binding, batch$binding) ||
      length(batch$bytes) != (start - 1L) * bytes)
    stop("The AR1 snapshot or order changed", call. = FALSE)
  local <- raw(count*bytes)
  if (isTRUE(ss$dsvert_gee_ar1_owner)) {
    next_index <- ss$dsvert_gee_ar1_next_index
    prev_index <- ss$dsvert_gee_ar1_prev_index
    if (length(next_index) != n || length(prev_index) != n)
      stop("Order owner has no private ordering", call. = FALSE)
    selectors <- raw(count*n*bytes)
    for (j in seq_len(count)) {
      i <- start+j-1L
      selected <- switch(transform, lead = next_index[[i]], lag = prev_index[[i]],
        nonlast = if (next_index[[i]] > 0L) i else 0L,
        nonfirst = if (prev_index[[i]] > 0L) i else 0L,
        interior = if (next_index[[i]] > 0L && prev_index[[i]] > 0L) i else 0L)
      if (selected > 0L) {
        selectors[((j-1L)*n+selected-1L)*bytes+1L] <- as.raw(1L)
        local[((j-1L)*bytes+1L):(j*bytes)] <- source[((selected-1L)*bytes+1L):(selected*bytes)]
      }
    }
    ss$.__ar1_choices <- jsonlite::base64_enc(selectors)
  } else {
    ss$.__ar1_inputs <- jsonlite::base64_enc(rep(source,count))
  }
  owner <- isTRUE(ss$dsvert_gee_ar1_owner)
  ss$.ar1_transform_batch <- batch
  ss$.__ar1_work <- list(n=n,start=start,count=count,ring=ring,
    binding=binding,operation=operation_id,owner=owner,
    operand_digest=.exact_gc_vecmul_value_digest(ss[[
      if (owner) ".__ar1_choices" else ".__ar1_inputs"]]),
    output_key=output_key,local=jsonlite::base64_enc(local))
  list(stored=TRUE,n=n,count=count)
}

# Commit only secret shares. No transformed row or selector is released.
dsvertGEEAR1TransformCommitDS <- function(session_id = NULL) {
  ss <- .S(session_id); w <- ss$.__ar1_work
  batch <- ss$.ar1_transform_batch
  if (!is.list(w) || !is.list(batch) || !identical(batch$binding,w$binding))
    stop("AR1 block was not prepared", call. = FALSE)
  if (!isTRUE(w$complete) || !identical(w$output_digest,
      .exact_gc_vecmul_value_digest(ss$.__ar1_cross)))
    stop("The AR1 product is not authenticated", call. = FALSE)
  bytes <- if (w$ring == 127L) 16L else 8L
  if (length(batch$bytes) != (w$start-1L)*bytes ||
      !identical(w$binding$source_digest,
        .exact_gc_vecmul_value_digest(ss[[w$binding$source_key]])) ||
      !identical(w$binding$destination_digest,
        .exact_gc_vecmul_value_digest(ss[[w$output_key]])))
    stop("The AR1 snapshot changed before commit", call. = FALSE)
  cross <- .exact_gc_validate_residue_records(ss$.__ar1_cross,w$ring,
    w$n*w$count,"AR1 products")
  sums <- lapply(seq_len(w$count), function(j) {
    chunk <- cross[((j-1L)*w$n*bytes+1L):(j*w$n*bytes)]
    value <- .callMpcTool("k2-fp-sum",list(fp_data=jsonlite::base64_enc(chunk),ring=paste0("ring",w$ring)))$sum_fp
    .dsvert_ar1_decode_share(value)
  })
  block <- .callMpcTool("k2-fp-add",list(a=jsonlite::base64_enc(do.call(c,sums)),
    b=w$local,ring=paste0("ring",w$ring)))$result
  batch$bytes <- c(batch$bytes,.dsvert_ar1_decode_share(block))
  complete <- w$start+w$count-1L == w$n
  if (complete) {
    ss[[w$output_key]] <- gsub("[\r\n]", "", jsonlite::base64_enc(batch$bytes))
    ss$.ar1_transform_batch <- NULL
  } else ss$.ar1_transform_batch <- batch
  ss$.__ar1_work <- ss$.__ar1_inputs <- ss$.__ar1_choices <- ss$.__ar1_cross <- NULL
  list(stored=TRUE,complete=complete)
}

.dsvert_ar1_operand <- function(ss, owner, operation, key, n, ring) {
  work <- ss$.__ar1_work
  expected <- if (owner) ".__ar1_choices" else ".__ar1_inputs"
  if (!is.list(work) || !identical(work$owner,owner) ||
      !identical(work$operation,operation) || !identical(key,expected) ||
      n != work$n*work$count || ring != work$ring ||
      !identical(work$operand_digest,.exact_gc_vecmul_value_digest(ss[[key]])))
    stop("The AR1 OT operand changed",call.=FALSE)
  invisible(TRUE)
}

.dsvert_ar1_product <- function(ss, value) {
  work <- ss$.__ar1_work
  work$output_digest <- .exact_gc_vecmul_value_digest(value)
  work$complete <- TRUE
  ss$.__ar1_work <- work
  invisible(NULL)
}

#' @title Per-cluster FP sum of a shared vector
#' @description Sum an FP share vector within each stored cluster. The output
#'   is still one additive scalar share per cluster; the client must aggregate
#'   the two DCF parties' outputs to recover the cluster-level sums.
#' @param share_key Session slot holding the n-vector FP share.
#' @param session_id Active MPC session identifier.
#' @param frac_bits Fixed-point fractional bits.
#' @param ring Integer 63 or 127.
#' @return list(per_cluster_fp, cluster_sizes, n_clusters).
#' @noRd
dsvertPerClusterSumShareDS <- function(share_key, session_id = NULL,
                                       frac_bits = 20L, ring = 63L) {
  if (is.null(session_id) || !nzchar(session_id)) {
    stop("session_id required", call. = FALSE)
  }
  ss <- .S(session_id)
  share <- ss[[share_key]]
  if (is.null(share)) {
    stop("share slot '", share_key, "' missing", call. = FALSE)
  }
  ids <- ss$dsvert_cluster_ids
  if (is.null(ids)) stop("cluster IDs missing", call. = FALSE)
  ring <- as.integer(ring)
  if (!ring %in% c(63L, 127L)) stop("ring must be 63 or 127", call. = FALSE)
  ring_tag <- if (ring == 127L) "ring127" else "ring63"
  if (ring == 127L) frac_bits <- 50L
  lvls <- seq_len(max(ids))
  sizes <- tabulate(ids, nbins = length(lvls))
  .dsvert_guard_cluster_sizes(sizes, "per-cluster share aggregate")
  out_fp <- character(length(lvls))
  for (ci in seq_along(lvls)) {
    mask <- as.numeric(ids == lvls[[ci]])
    mask_fp <- .callMpcTool("k2-float-to-fp",
      list(values = mask, frac_bits = as.integer(frac_bits),
           ring = ring_tag))$fp_data
    masked <- .callMpcTool("k2-fp-vec-mul", list(
      a = share, b = mask_fp, frac_bits = as.integer(frac_bits),
      ring = ring_tag))
    s <- .callMpcTool("k2-fp-sum", list(fp_data = masked$result,
                                         ring = ring_tag))
    out_fp[[ci]] <- s$sum_fp
  }
  list(per_cluster_fp = out_fp,
       cluster_sizes = sizes,
       n_clusters = length(lvls))
}

#' @title Store a share of one minus the current binomial mean
#' @description Computes additive shares of \eqn{1-p} from the current
#'   \code{secure_mu_share} slot, used by GLMM to form
#'   \eqn{p(1-p)} with Beaver multiplication.
#' @param output_key Session slot for the result.
#' @param is_party0 Logical; TRUE for the first DCF party.
#' @param session_id Active MPC session identifier.
#' @param frac_bits Fixed-point fractional bits.
#' @param ring Integer 63 or 127.
#' @return list(stored, output_key, n).
#' @noRd
dsvertGLMMOneMinusMuDS <- function(output_key = "glmm_one_minus_mu_share",
                                   is_party0 = FALSE,
                                   session_id = NULL,
                                   frac_bits = 20L,
                                   ring = 63L) {
  if (is.null(session_id) || !nzchar(session_id)) {
    stop("session_id required", call. = FALSE)
  }
  ss <- .S(session_id)
  if (is.null(ss$secure_mu_share)) {
    stop("secure_mu_share missing", call. = FALSE)
  }
  n <- as.integer(ss$k2_x_n)
  ring <- as.integer(ring)
  if (!ring %in% c(63L, 127L)) stop("ring must be 63 or 127", call. = FALSE)
  ring_tag <- if (ring == 127L) "ring127" else "ring63"
  if (ring == 127L) frac_bits <- 50L
  one_vals <- if (isTRUE(is_party0)) rep(1, n) else rep(0, n)
  one_fp <- .callMpcTool("k2-float-to-fp", list(
    values = one_vals, frac_bits = as.integer(frac_bits), ring = ring_tag))
  res <- .callMpcTool("k2-fp-sub", list(
    a = one_fp$fp_data, b = ss$secure_mu_share,
    frac_bits = as.integer(frac_bits), ring = ring_tag))
  ss[[output_key]] <- res$result
  list(stored = TRUE, output_key = output_key, n = n)
}
