#' @title Update a shared GLMM offset
#' @description Install public precision factors, expand one shared group
#'   effect, or accumulate its shared row contribution. No effect is opened.
#' @param action One of prepare, expand, accumulate, or finish.
#' @param denominators Public positive working precision for each group.
#' @param group Group index for the expansion.
#' @param is_party0 Whether this peer holds the public constant share.
#' @param session_id MPC session.
#' @return An acknowledgement and public dimensions.
#' @export
dsvertGLMMOffsetDS <- function(action, denominators = NULL, group = NULL,
                               is_party0 = FALSE, session_id) {
  ss <- .S(session_id)
  meta <- dsvertGroupInfoDS(session_id)
  if (meta$ring != 127L || meta$q != 1L || meta$n != ss$k2_x_n)
    stop("Shared GLMM offsets require a Ring127 random-intercept design", call. = FALSE)
  ng <- length(meta$sizes)
  encode <- function(value) gsub("[\r\n]", "", jsonlite::base64_enc(value))
  read_share <- function(key, count) {
    value <- ss[[key]]
    if (!is.character(value) || length(value) != 1L ||
        length(jsonlite::base64_dec(value)) != count * 16L)
      stop("Incomplete shared GLMM offset state", call. = FALSE)
    value
  }
  if (identical(action, "prepare")) {
    if (!is.numeric(denominators) || length(denominators) != ng ||
        any(!is.finite(denominators)) || any(denominators <= 0))
      stop("Invalid GLMM working precision", call. = FALSE)
    values <- if (isTRUE(is_party0)) 1 / denominators else numeric(ng)
    ss$glmm_precision_inverse <- .callMpcTool("k2-float-to-fp", list(
      values = I(values), ring = "ring127", frac_bits = 50L))$fp_data
    ss$glmm_offset_accumulator <- encode(raw(meta$n * 16L))
    ss$.glmm_offset_next <- 1L
  } else if (identical(action, "expand")) {
    if (!is.numeric(group) || length(group) != 1L || is.na(group) ||
        group != as.integer(group) || group < 1L || group > ng ||
        !identical(as.integer(group), ss$.glmm_offset_next))
      stop("Out-of-order GLMM group expansion", call. = FALSE)
    effects <- jsonlite::base64_dec(read_share("glmm_effect_share", ng))
    index <- seq.int((group - 1L) * 16L + 1L, group * 16L)
    ss$glmm_effect_rows <- encode(rep(effects[index], meta$n))
    ss$.glmm_offset_expanded <- as.integer(group)
  } else if (identical(action, "accumulate")) {
    if (is.null(ss$.glmm_offset_expanded) ||
        !identical(ss$.glmm_offset_expanded, ss$.glmm_offset_next))
      stop("A GLMM group has not been expanded", call. = FALSE)
    ss$glmm_offset_accumulator <- .callMpcTool("k2-fp-add", list(
      a = read_share("glmm_offset_accumulator", meta$n),
      b = read_share("glmm_offset_product", meta$n),
      frac_bits = 50L, ring = "ring127"))$result
    ss$.glmm_offset_next <- ss$.glmm_offset_next + 1L
    ss$.glmm_offset_expanded <- NULL
  } else if (identical(action, "finish")) {
    if (!identical(ss$.glmm_offset_next, ng + 1L))
      stop("Incomplete shared GLMM offset update", call. = FALSE)
    ss$k2_offset_fp <- read_share("glmm_offset_accumulator", meta$n)
    ss$k2_offset_column <- NULL
    for (key in c("glmm_effect_rows", "glmm_offset_product", "glmm_effect_share",
                  "glmm_offset_accumulator", ".glmm_offset_next")) ss[[key]] <- NULL
  } else stop("Unknown shared GLMM offset action", call. = FALSE)
  list(stored = TRUE, n = meta$n, n_clusters = ng)
}
