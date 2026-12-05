#' Share a guarded grouped random-effects design
#'
#' The outcome custodian keeps membership and original labels locally. The
#' peer receives additive shares of indicator-times-design columns only.
#' @param data_name Aligned data frame.
#' @param cluster_col Cluster column owned by this custodian.
#' @param z_columns Numeric random-slope columns, excluding the intercept.
#' @param peer_pk Authenticated peer transport key.
#' @param session_id MPC session.
#' @param ring Fixed-point ring, 63 or 127.
#' @return Guarded group sizes and design crossproducts, plus encrypted shares.
#' @export
dsvertGroupDesignShareDS <- function(data_name, cluster_col, z_columns = NULL,
    peer_pk, session_id, ring = 127L) {
  .validate_data_name(data_name)
  ss <- .S(session_id)
  .dsvert_validate_recipient_pk(peer_pk, ss, "peer")
  data <- .resolveData(data_name, parent.frame(), session_id)
  if (!is.data.frame(data) || !all(c(cluster_col, z_columns) %in% names(data)))
    stop("Grouped design columns are unavailable", call. = FALSE)
  .dsvert_group_design_share(data, cluster_col, z_columns, peer_pk, session_id, ring)
}

.dsvert_group_design_share <- function(data, cluster_col, z_columns, peer_pk, session_id, ring) {
  ss <- .S(session_id)
  .dsvert_validate_recipient_pk(peer_pk, ss, "peer")
  id <- data[[cluster_col]]
  if (anyNA(id)) stop("Incomplete cluster membership", call. = FALSE)
  groups <- split(seq_len(nrow(data)), factor(id))
  sizes <- lengths(groups)
  .dsvert_guard_cluster_sizes(sizes)
  q <- length(z_columns) + 1L
  if (length(z_columns)) .dsvert_guard_model(data[z_columns], q)
  Z <- if (length(z_columns)) cbind(1, as.matrix(data[z_columns])) else matrix(1, nrow(data), 1L)
  if (!is.numeric(Z) || any(!is.finite(Z))) stop("Invalid grouped design", call. = FALSE)
  ring <- as.integer(ring)
  if (!ring %in% c(63L, 127L)) stop("Invalid fixed-point ring", call. = FALSE)
  tag <- paste0("ring", ring); fb <- if (ring == 127L) 50L else 20L
  peer_shares <- list(); keys <- matrix("", length(groups), q)
  ztz <- vector("list", length(groups))
  for (g in seq_along(groups)) {
    ix <- groups[[g]]
    ztz[[g]] <- unname(crossprod(Z[ix, , drop = FALSE]))
    for (j in seq_len(q)) {
      key <- paste0("group_design_", g, "_", j)
      values <- numeric(nrow(data)); values[ix] <- Z[ix, j]
      fp <- .callMpcTool("k2-float-to-fp", list(values = values,
        frac_bits = fb, ring = tag))$fp_data
      shares <- .callMpcTool("k2-split-fp-share", list(data_fp = fp,
        n = nrow(data), ring = tag))
      ss[[key]] <- shares$own_share; peer_shares[[key]] <- shares$peer_share
      keys[g, j] <- key
    }
  }
  metadata <- list(sizes = unname(sizes), n = nrow(data), q = q, ring = ring,
    keys = keys)
  ss$group_design <- metadata
  ss$.group_design_rows <- unname(groups)
  payload <- jsonlite::base64_enc(charToRaw(jsonlite::toJSON(
    list(metadata = metadata, shares = peer_shares), auto_unbox = TRUE, digits = NA)))
  sealed <- .callMpcTool("transport-encrypt", list(data = payload,
    recipient_pk = .base64url_to_base64(peer_pk)))
  list(peer_blob = base64_to_base64url(sealed$sealed), sizes = unname(sizes),
    n = nrow(data), q = q, keys = keys, ZtZ = ztz)
}

#' Receive a shared grouped design
#' @param session_id MPC session.
#' @return An acknowledgement, without row values.
#' @export
dsvertGroupDesignReceiveDS <- function(session_id) {
  .dsvert_group_design_receive(session_id, "group_design_blob")
}

.dsvert_group_design_receive <- function(session_id, blob_key) {
  ss <- .S(session_id)
  blob <- .blob_consume(blob_key, ss)
  if (is.null(blob)) stop("Grouped design transfer is missing", call. = FALSE)
  dec <- .callMpcTool("transport-decrypt", list(
    sealed = .base64url_to_base64(blob), recipient_sk = .key_get("transport_sk", ss)))
  payload <- jsonlite::fromJSON(rawToChar(jsonlite::base64_dec(dec$data)), simplifyVector = FALSE)
  meta <- payload$metadata
  sizes <- as.integer(unlist(meta$sizes)); q <- as.integer(meta$q)
  n <- as.integer(meta$n); ring <- as.integer(meta$ring)
  .dsvert_guard_cluster_sizes(sizes)
  if (sum(sizes) != n || !ring %in% c(63L, 127L) || q < 1L ||
      length(payload$shares) != length(sizes) * q)
    stop("Invalid grouped design transfer", call. = FALSE)
  expected <- unlist(lapply(seq_along(sizes), function(g)
    paste0("group_design_", g, "_", seq_len(q))))
  if (!setequal(names(payload$shares), expected)) stop("Invalid grouped design slots", call. = FALSE)
  for (key in expected) {
    value <- payload$shares[[key]]
    bytes <- jsonlite::base64_dec(value)
    if (length(bytes) != n * if (ring == 127L) 16L else 8L)
      stop("Invalid grouped design share length", call. = FALSE)
    ss[[key]] <- value
  }
  ss$group_design <- list(sizes = sizes, n = n, q = q, ring = ring)
  ss$.group_design_rows <- NULL
  list(stored = TRUE, n_clusters = length(sizes))
}

#' Read public grouped-design dimensions
#' @param session_id MPC session.
#' @return Group sizes and design dimensions after their admission check.
#' @export
dsvertGroupInfoDS <- function(session_id) {
  meta <- .S(session_id)$group_design
  if (is.null(meta)) stop("Grouped design is not initialized", call. = FALSE)
  .dsvert_guard_cluster_sizes(as.integer(meta$sizes))
  list(sizes = as.integer(meta$sizes), n = as.integer(meta$n),
    q = as.integer(meta$q), ring = as.integer(meta$ring))
}
