.lmm_gram_call <- function(ss, command, arguments) {
  if (isTRUE(ss$lmm_gram_resident)) .dsvert_share_call(ss, command, arguments)
  else .callMpcTool(command, arguments)
}
.lmm_gram_seal <- function(ss, values, peer_pk) {
  if (isTRUE(ss$lmm_gram_resident))
    return(.dsvert_share_seal_bundle(ss, values, peer_pk))
  payload <- jsonlite::toJSON(values, auto_unbox = TRUE)
  .callMpcTool("transport-encrypt", list(
    data = jsonlite::base64_enc(charToRaw(as.character(payload))),
    recipient_pk = .base64url_to_base64(peer_pk)))$sealed
}
.lmm_gram_open <- function(ss, blob, secret_key) {
  if (isTRUE(ss$lmm_gram_resident))
    return(.dsvert_share_open_bundle(ss, blob, secret_key))
  dec <- .callMpcTool("transport-decrypt", list(
    sealed = .base64url_to_base64(blob), recipient_sk = secret_key))
  jsonlite::fromJSON(rawToChar(jsonlite::base64_dec(dec$data)))
}
.lmm_gram_drop <- function(ss, values) {
  if (isTRUE(ss$lmm_gram_resident)) .dsvert_share_drop(ss, values)
  invisible(NULL)
}
.lmm_gram_validate_vectors <- function(ss, values) {
  if (!is.list(values) || !length(values) || is.null(names(values)) ||
      anyNA(names(values)) || any(!nzchar(names(values))) || anyDuplicated(names(values)))
    stop("Invalid Gram share bundle", call. = FALSE)
  expected <- as.double(ss$lmm_gram_n) * if (ss$lmm_gram_ring == "ring127") 16 else 8
  if (!is.finite(expected) || expected < 1 || any(vapply(values, function(x)
      !identical(as.double(.dsvert_share_info(ss, x)$bytes), expected), logical(1L))))
    stop("Invalid Gram share shape", call. = FALSE)
  invisible(NULL)
}

#' @title Seed a single constant cluster for the OLS Gram fast-path
#' @description Sets every observation to one constant cluster so the LMM Gram
#'   driver, run with a zero variance-ratio, degenerates to the ordinary
#'   normal-equations solve used by the gaussian GLM one-shot. The constant
#'   cluster carries no information.
#' @param data_name Aligned data-frame name on this server.
#' @param source_session_id Optional existing session holding standardized local data.
#' @param session_id Active MPC session id.
#' @return list(n).
k2SeedSingleClusterDS <- function(data_name, session_id = NULL, source_session_id = NULL) {
  if (!is.null(source_session_id)) {
    origin <- .S(source_session_id)
    if (!identical(origin$std_data_name, data_name) || !is.data.frame(origin$std_data))
      stop("Standardized analysis data are unavailable in the source session", call. = FALSE)
    .dsvert_guard_model(origin$std_data, ncol(origin$std_data))
    target <- .S(session_id)
    target$std_data <- origin$std_data
    target$std_data_name <- data_name
    target$k2_numeric_family <- origin$k2_numeric_family
  }
  if (is.null(session_id) || !nzchar(session_id))
    stop("session_id required", call. = FALSE)
  .validate_data_name(data_name)
  data <- .resolveData(data_name, parent.frame(), session_id)
  if (!is.data.frame(data))
    stop("Object '", data_name, "' is not a data frame", call. = FALSE)
  ss <- .S(session_id)
  .k2_enforce_K(ss, 2L, "k2SeedSingleClusterDS")
  ss$k2_lmm_cluster_ids <- rep(1L, nrow(data))
  list(n = nrow(data))
}

#' @title LMM closed-form GLS: local Gram blocks + share transformed columns
#' @description Per-server aggregate. Computes the Laird-Ware cluster-mean-
#'   centred transformed design columns in-place:
#'   \preformatted{
#'   tilde_v_j = v_j - lambda_c(j) * mean(v over cluster c(j))
#'   }
#'   and returns:
#'     - XtX_local: p_local x p_local matrix of local inner products
#'     - Xty_local: p_local vector (only if this server owns y_var)
#'     - yty: scalar (only if this server owns y_var)
#'     - n
#'   Also generates Ring63 FP shares of EACH transformed column,
#'   storing own share under \code{ss$lmm_gram_col_<name>} and
#'   returning the peer share sealed to \code{peer_pk} for client
#'   relay. The subsequent Beaver vecmul pipeline uses these shares
#'   to fill the cross-server entries of X'X and X'y.
#'
#'   Cluster IDs must be broadcast via
#'   \code{dsvertLMMBroadcastClusterIDsDS} /
#'   \code{dsvertLMMReceiveClusterIDsDS} beforehand.
#'
#'   Only aggregates escape this server: scalar Gram entries (already
#'   computable from existing GLM pipeline) and transport-sealed FP
#'   share blobs (random to the peer until combined).
#'
#' @param data_name Character. Name of the data frame symbol on the server.
#' @param columns Character vector. Column names to include in the local Gram block.
#' @param y_var Character. Name of the outcome column on the label server.
#' @param lambda_per_cluster Numeric vector. Cluster-mean shrinkage factor per cluster (Laird-Ware).
#' @param create_intercept Logical. If TRUE, prepend a synthetic intercept column.
#' @param intercept_col Character. Name of the synthetic intercept column when \code{create_intercept = TRUE}.
#' @param peer_pk Character (base64url). Peer party's transport public key for sealed shares.
#' @param session_id Character. Active MPC session identifier.
#' @param frac_bits Integer. Fixed-point fractional-bit precision (e.g. 20 for Ring63, 50 for Ring127).
#' @param share_scale Numeric. Optional scaling factor applied to the FP shares before sealing.
#' @param column_scales Numeric vector. Per-column scaling factors used during standardisation.
#' @param standardize Logical. If TRUE, standardise columns to unit SD before computing the Gram block.
#' @param ring Integer (63 or 127). MPC ring selector; controls fixed-point precision.
#' @param resident Logical. Retain Gram shares in the persistent runtime. All
#'   consumers of this session must support resident handles.
dsvertLMMLocalGramDS <- function(data_name, columns,
                                  y_var = NULL,
                                  lambda_per_cluster,
                                  create_intercept = FALSE,
                                  intercept_col = "dsvertlmmint",
                                  peer_pk,
                                  session_id = NULL,
                                  frac_bits = 20L,
                                  share_scale = 1.0,
                                  column_scales = NULL,
                                  standardize = FALSE,
                                  ring = "ring63", resident = FALSE) {
  if (is.null(session_id) || !nzchar(session_id))
    stop("session_id required", call. = FALSE)
  .k2_enforce_K(.S(session_id), 2L, "dsvertLMMLocalGramDS")
  .validate_data_name(data_name)
  data <- .resolveData(data_name, parent.frame(), session_id)
  if (!is.data.frame(data)) stop("not a data frame", call. = FALSE)
  ss <- .S(session_id)
  .dsvert_validate_recipient_pk(peer_pk, ss, "peer")
  if (!all(c(columns, y_var) %in% names(data))) stop("Model columns are unavailable", call. = FALSE)
  .dsvert_guard_model(data[unique(c(columns, y_var))], length(columns) + 1L,
    response = y_var)
  ids <- ss$k2_lmm_cluster_ids
  if (is.null(ids)) stop("cluster IDs not in session", call. = FALSE)
  lambda <- as.numeric(lambda_per_cluster)
  lam_per_obs <- lambda[ids]
  n <- nrow(data)

  tx <- list()  # named numeric columns (transformed)
  # Column standardization:
  # dividing each raw column by its public SD before cluster-mean centering
  # equalizes the Gram diagonal and reduces kappa(X~^T X~) from O(1e5-1e6)
  # to O(1-1e3), amplifying MPC precision from rel~1e-4 to rel~1e-8 on
  # |beta|>1 coefficients. Scales are supplied by the client from the
  # already-documented scalar aggregate dsvertLocalMomentsDS (same P3 tier
  # as mean/sd releases in ds.vertDesc). Intercept column is NOT scaled
  # (its magnitude is governed by lambda_i, not user data). y_var is NOT
  # scaled so that beta_std_j = beta_raw_j x s_j and the client unscaling
  # beta_raw_j = beta_std_j / s_j is a clean per-coefficient divide.
  scale_vec <- function(v) {
    if (is.null(column_scales)) return(1.0)
    sj <- column_scales[[v]]
    if (is.null(sj) || length(sj) != 1L || !is.finite(as.numeric(sj)) ||
        as.numeric(sj) <= 0) return(1.0)
    as.numeric(sj)
  }
  # Transform local predictors.
  for (v in columns) {
    if (!v %in% names(data)) next
    x <- as.numeric(data[[v]])
    sj <- scale_vec(v)
    if (sj != 1.0) x <- x / sj
    cl_means <- tapply(x, ids, function(z) mean(z, na.rm = TRUE))
    cm_obs <- as.numeric(cl_means[as.character(ids)])
    out <- x - lam_per_obs * cm_obs
    out[is.na(out)] <- 0
    tx[[v]] <- out
  }
  # Intercept column on outcome server only.
  if (isTRUE(create_intercept)) {
    val <- 1 - lam_per_obs
    val[is.na(val)] <- 1
    tx[[intercept_col]] <- val
  }
  # Post-centering L2 standardization closes the X4 rel<1e-4 gap:
  # the raw Gram X~^T X~ has kappaapprox5.57e5 on mixed-scale designs; dividing
  # each centered column by its L2 norm shrinks kappa to O(10), amplifying
  # MPC precision from rel~1e-4 to rel~1e-8. Scales are returned to the
  # client so it can unscale beta at the end. L2 of each centered column
  # is a scalar aggregate (same P3 tier as mean/sd releases in
  # ds.vertDesc) -- no new disclosure.
  use_std <- isTRUE(standardize)
  l2_scales <- setNames(rep(1.0, length(names(tx))), names(tx))
  if (use_std) {
    for (nm in names(tx)) {
      v <- tx[[nm]]
      l2 <- sqrt(sum(v * v))
      if (is.finite(l2) && l2 > 0) {
        tx[[nm]] <- v / l2
        l2_scales[nm] <- l2
      }
    }
  }
  # y is NOT standardized: unscaling then becomes beta_raw_j = beta_std_j / s_j
  # (and y stays in original units so downstream sigma^2/sigma_b^2 consumers work
  # without re-scaling).
  # Transform y if this server owns it.
  y_tx <- NULL
  y_key <- NULL
  if (!is.null(y_var) && nzchar(y_var) && y_var %in% names(data)) {
    y <- as.numeric(data[[y_var]])
    cl_means <- tapply(y, ids, function(z) mean(z, na.rm = TRUE))
    cm_obs <- as.numeric(cl_means[as.character(ids)])
    y_tx <- y - lam_per_obs * cm_obs
    y_tx[is.na(y_tx)] <- 0
    y_key <- paste0(y_var, ".Y")
  }

  # Ordered column list for the local block (intercept first if owned,
  # then declared columns in `columns` order).
  col_order <- if (isTRUE(create_intercept))
    c(intercept_col, intersect(columns, names(tx))) else intersect(columns, names(tx))
  p_local <- length(col_order)
  X_local <- if (p_local > 0L)
    do.call(cbind, tx[col_order]) else matrix(0, n, 0)

  # Local Gram blocks. For the cross-Gram entries the client gets
  # scalar aggregates from downstream Beaver rounds; here we compute
  # the within-server blocks exactly.
  XtX_local <- as.matrix(crossprod(X_local))
  Xty_local <- if (!is.null(y_tx) && p_local > 0L)
    as.numeric(crossprod(X_local, y_tx)) else numeric(0)
  yty       <- if (!is.null(y_tx)) as.numeric(sum(y_tx^2)) else NA_real_

  # Share each transformed column as Ring63 FP for subsequent Beaver
  # dot products with the peer's columns. Own share stored under a
  # canonical session key; peer share sealed into a single blob.
  # SNR-boost via SHARE_SCALE (band-aid for Ring63 FP floor): multiply every shared column by share_scale so cross-Gram
  # Beaver products operate on values with larger absolute magnitude
  # vs the fixed ~1e-4 absolute Ring63 rounding error. Per docs/acceptance
  # Sec.LMM iterative-refinement band-aid. X, ytilde both pre-multiplied so the
  # GLS solution is INVARIANT (beta = solve(c^2XtX, c^2Xty) = solve(XtX, Xty)).
  # The within-server XtX_local and Xty_local ALSO scale by c^2 and c^2
  # so the client-side assembly is consistent.
  sc <- as.numeric(share_scale)
  if (!is.finite(sc) || sc <= 0) sc <- 1.0
  # Ring dispatch (task #121 LMM Ring127 migration). Ring127 path uses
  # fracBits=50 (Uint128 shares) for a ~2^30 reduction in per-Beaver
  # truncation rounding error vs the Ring63 fracBits=20 baseline. Server storage
  # is base64-wrapped so R is agnostic to the 8-byte vs 16-byte layout.
  ring_tag <- if (is.character(ring)) ring else "ring63"
  if (!(ring_tag %in% c("ring63", "ring127"))) {
    stop("dsvertLMMLocalGramDS: ring must be 'ring63' or 'ring127'",
         call. = FALSE)
  }
  fp_frac <- if (ring_tag == "ring127") 50L else as.integer(frac_bits)
  if (!is.logical(resident) || length(resident) != 1L || is.na(resident))
    stop("resident must be TRUE or FALSE", call. = FALSE)
  ss$lmm_gram_resident <- isTRUE(resident) && !identical(getOption("dsvert.mpc.worker", TRUE), FALSE)
  peer_shares <- list()
  share_col <- function(name, vec) {
    fp <- .lmm_gram_call(ss, "k2-float-to-fp",
      list(values = as.numeric(sc * vec),
           frac_bits = fp_frac,
           ring = ring_tag))$fp_data
    split_res <- .lmm_gram_call(ss, "k2-split-fp-share",
      list(data_fp = fp, n = length(vec), ring = ring_tag))
    ss[[paste0("lmm_gram_col_", name)]] <- split_res$own_share
    peer_shares[[name]] <<- split_res$peer_share
    .lmm_gram_drop(ss, fp)
  }
  for (nm in col_order) share_col(nm, tx[[nm]])
  if (!is.null(y_tx)) share_col(y_key, y_tx)
  # Record the ring / frac_bits for R1/R2 callers that bind to the session.
  ss$lmm_gram_ring <- ring_tag
  ss$lmm_gram_frac_bits <- as.integer(fp_frac)
  # Scale the within-server XtX and Xty blocks to match the share-scale
  # applied to the Beaver cross blocks above; these are computed in
  # double precision (no FP floor) but their magnitudes must match the
  # cross blocks after scaling so client assembly is coherent.
  if (sc != 1.0) {
    XtX_local <- XtX_local * (sc * sc)
    if (length(Xty_local) > 0L) Xty_local <- Xty_local * (sc * sc)
    if (!is.na(yty)) yty <- yty * (sc * sc)
  }
  ss$lmm_gram_share_scale <- sc

  sealed <- .lmm_gram_seal(ss, peer_shares, peer_pk)
  .lmm_gram_drop(ss, peer_shares)

  # Store n and a list of local column keys for R1/R2 helpers.
  ss$lmm_gram_n <- as.integer(n)
  ss$lmm_gram_local_cols <- col_order
  ss$lmm_gram_y_key <- y_key

  list(XtX_local   = XtX_local,
       Xty_local   = Xty_local,
       yty         = yty,
       n           = n,
       column_names = col_order,
       y_key       = y_key,
       l2_scales   = as.list(l2_scales[col_order]),
       peer_blob   = base64_to_base64url(sealed))
}

#' @title LMM closed-form GLS: receive peer's column shares
#' @description Per-party aggregate. Consumes the peer's sealed share
#'   blob (relayed via \code{mpcStoreBlobDS} under
#'   \code{"k2_lmm_gram_peer_shares"}), decrypts it, and stores each
#'   column's FP share under \code{ss$lmm_gram_col_<name>} so the
#'   subsequent Beaver vecmul rounds can dereference it by name.
#' @param session_id Character. Active MPC session identifier.
dsvertLMMReceiveGramSharesDS <- function(session_id = NULL) {
  if (is.null(session_id) || !nzchar(session_id))
    stop("session_id required", call. = FALSE)
  ss <- .S(session_id)
  .k2_enforce_K(ss, 2L, "dsvertLMMReceiveGramSharesDS")
  blob <- .blob_consume("k2_lmm_gram_peer_shares", ss)
  if (is.null(blob))
    stop("LMM gram peer-shares blob missing; relay after LocalGram",
         call. = FALSE)
  tsk <- .key_get("transport_sk", ss)
  if (is.null(tsk)) stop("transport_sk missing", call. = FALSE)
  payload <- .lmm_gram_open(ss, blob, tsk)
  .lmm_gram_validate_vectors(ss, payload)
  if (any(names(payload) %in% c(ss$lmm_gram_local_cols, ss$lmm_gram_y_key)))
    stop("Gram peer columns conflict with local columns", call. = FALSE)
  stored <- character(0)
  for (nm in names(payload)) {
    ss[[paste0("lmm_gram_col_", nm)]] <- payload[[nm]]
    stored <- c(stored, nm)
  }
  ss$lmm_gram_peer_cols <- stored
  list(stored = stored, n_cols = length(stored))
}

#' @title LMM closed-form GLS: Beaver dot product of two shared columns
#' @description Per-party aggregate. Given two session keys containing
#'   FP shares of vectors x and y (n-long), runs one round of Beaver
#'   multiplication followed by FP summation to produce this party's
#'   share of the scalar \code{x^T y}. Requires a Beaver triple to have
#'   been consumed into the session via
#'   the IKNP finalizer by the dealer relay.
#'
#'   The R1 variant produces masked outputs for the peer; the R2
#'   variant consumes the peer's masks and reveals the party's output
#'   share, then reduces to a scalar via \code{k2-fp-sum}.
#' @param peer_pk Character (base64url). Peer party's transport public key for sealed shares.
#' @param x_col Character. Name of the X column (or share key) to use in the Beaver vecmul.
#' @param y_col Character. Name of the Y column (or share key) to use in the Beaver vecmul.
#' @param session_id Character. Active MPC session identifier.
#' @param frac_bits Integer. Fixed-point fractional-bit precision (e.g. 20 for Ring63, 50 for Ring127).
#' @param ring Integer (63 or 127). MPC ring selector; controls fixed-point precision.
dsvertLMMGramR1DS <- function(peer_pk, x_col, y_col,
                               session_id = NULL, frac_bits = 20L,
                               ring = NULL) {
  if (is.null(session_id) || !nzchar(session_id))
    stop("session_id required", call. = FALSE)
  ss <- .S(session_id)
  .k2_enforce_K(ss, 2L, "dsvertLMMGramR1DS")
  .dsvert_validate_recipient_pk(peer_pk, ss, "peer")
  x_key <- paste0("lmm_gram_col_", x_col)
  y_key <- paste0("lmm_gram_col_", y_col)
  if (is.null(ss[[x_key]]) || is.null(ss[[y_key]]))
    stop("column shares missing: ", x_col, " / ", y_col, call. = FALSE)
  n <- as.integer(ss$lmm_gram_n)
  # Ring inherits from the LocalGram call that installed the shares,
  # unless the caller overrides. Task #121: Ring127 threading.
  ring_tag <- if (!is.null(ring) && nzchar(ring)) ring else
                if (!is.null(ss$lmm_gram_ring)) ss$lmm_gram_ring else "ring63"
  fb <- if (ring_tag == "ring127") 50L else as.integer(frac_bits)
  if (!identical(ring_tag, ss$lmm_gram_ring) || !identical(fb, ss$lmm_gram_frac_bits))
    stop("Gram arithmetic differs from the prepared columns", call. = FALSE)
  if (!is.null(ss$lmm_gram_pending)) stop("A Gram product is already pending", call. = FALSE)
  triple <- ss$k2_beaver_vecmul_triple
  if (isTRUE(ss$lmm_gram_resident)) triple <- .dsvert_share_import(ss, triple)
  r1 <- .lmm_gram_call(ss, "k2-beaver-vecmul-round1", list(
    x_fp = ss[[x_key]], y_fp = ss[[y_key]],
    triple_blob = triple,
    n = n, frac_bits = fb, ring = ring_tag))
  masked <- list(d_fp = r1$d_fp, e_fp = r1$e_fp)
  sealed <- .lmm_gram_seal(ss, masked, peer_pk)
  .lmm_gram_drop(ss, masked)
  ss$lmm_gram_pending <- list(x_col = x_col, y_col = y_col, triple = triple,
    x = ss[[x_key]], y = ss[[y_key]], n = n, ring = ring_tag, frac_bits = fb)
  list(peer_blob = base64_to_base64url(sealed))
}

#' LMM Gram R2: close peer-Beaver-share round on a single (x_col, y_col)
#'
#' Server-side R2 round of the LMM Gram Beaver vecmul protocol. Consumes
#' the peer-masked share blob deposited by the client after R1 and stores
#' the closed share into the per-pair session slot.
#'
#' @param is_party0 Logical. TRUE for the coordinator party.
#' @param x_col,y_col Integer column indices participating in this Gram entry.
#' @param session_id MPC session id.
#' @param frac_bits Fractional bits of the FP encoding (20 for ring63, 50 for ring127).
#' @param ring 63L or 127L (default derived from session).
#' @return list(stored = TRUE).
#' @keywords internal
dsvertLMMGramR2DS <- function(is_party0, x_col, y_col,
                               session_id = NULL, frac_bits = 20L,
                               ring = NULL) {
  if (is.null(session_id) || !nzchar(session_id))
    stop("session_id required", call. = FALSE)
  ss <- .S(session_id)
  .k2_enforce_K(ss, 2L, "dsvertLMMGramR2DS")
  x_key <- paste0("lmm_gram_col_", x_col)
  y_key <- paste0("lmm_gram_col_", y_col)
  pending <- ss$lmm_gram_pending
  if (is.null(pending) || !identical(pending$x_col, x_col) || !identical(pending$y_col, y_col))
    stop("Gram product does not match the pending round", call. = FALSE)
  ring_tag <- if (!is.null(ring) && nzchar(ring)) ring else ss$lmm_gram_ring
  fb <- if (ring_tag == "ring127") 50L else as.integer(frac_bits)
  if (!identical(pending$x, ss[[x_key]]) || !identical(pending$y, ss[[y_key]]) ||
      !identical(pending$n, as.integer(ss$lmm_gram_n)) ||
      !identical(pending$ring, ring_tag) || !identical(pending$frac_bits, fb))
    stop("Gram inputs changed between rounds", call. = FALSE)
  blob <- .blob_consume("k2_beaver_vecmul_peer_masked", ss)
  if (is.null(blob))
    stop("peer masked blob missing; client must relay after R1",
         call. = FALSE)
  tsk <- .key_get("transport_sk", ss)
  payload <- .lmm_gram_open(ss, blob, tsk)
  if (!identical(sort(names(payload)), c("d_fp", "e_fp")))
    stop("Invalid Gram masked bundle", call. = FALSE)
  .lmm_gram_validate_vectors(ss, payload)
  n <- as.integer(ss$lmm_gram_n)
  res <- .lmm_gram_call(ss, "k2-beaver-vecmul-round2", list(
    x_fp = ss[[x_key]], y_fp = ss[[y_key]],
    triple_blob = pending$triple,
    peer_d_fp = payload$d_fp, peer_e_fp = payload$e_fp,
    is_party0 = isTRUE(is_party0),
    n = n, frac_bits = fb, ring = ring_tag))
  if (isTRUE(ss$lmm_gram_resident)) {
    .lmm_gram_validate_vectors(ss, list(z_fp = res$z_fp))
    .dsvert_guard_min_agg_count(n, "Gram product sum")
  } else .dsvert_guard_share_aggregate(res$z_fp, ring_tag)
  # Reduce to scalar: sum the element-wise product share.
  sc <- .lmm_gram_call(ss, "k2-fp-sum",
                      list(fp_data = res$z_fp, ring = ring_tag))
  .lmm_gram_drop(ss, c(payload, list(res$z_fp, pending$triple)))
  if (identical(ss$k2_beaver_vecmul_triple, pending$triple)) ss$k2_beaver_vecmul_triple <- NULL
  ss$lmm_gram_pending <- NULL
  list(scalar_share = sc$sum_fp,
       x_col = x_col, y_col = y_col)
}
