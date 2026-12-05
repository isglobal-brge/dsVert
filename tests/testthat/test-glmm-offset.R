test_that("shared offset expansion returns dimensions and preserves the shares", {
  sid <- paste0("offset-", sample.int(1e8, 1L))
  ss <- .S(sid)
  on.exit(.cleanup_session(sid), add = TRUE)
  ss$k2_ring <- 127L; ss$k2_x_n <- 12L
  ss$group_design <- list(n = 12L, sizes = rep(4L, 3L), q = 1L, ring = 127L)
  effects <- as.raw(seq_len(48L))
  ss$glmm_effect_share <- jsonlite::base64_enc(effects)
  ss$.glmm_offset_next <- 1L
  result <- dsvertGLMMOffsetDS("expand", group = 1L, session_id = sid)
  expect_named(result, c("stored", "n", "n_clusters"))
  expect_identical(jsonlite::base64_dec(ss$glmm_effect_rows), rep(effects[1:16], 12L))
  expect_no_error(.exact_gc_validate_residue_records(ss$glmm_effect_rows, 127L, 12L, "offset"))
  expect_error(dsvertGLMMOffsetDS("finish", session_id = sid), "Incomplete")
  expect_null(.S(sid)$glmm_effect_share)
})

test_that("shared offset refusal destroys the complete active state", {
  sid <- paste0("offset-", sample.int(1e8, 1L))
  ss <- .S(sid)
  on.exit(.cleanup_session(sid), add = TRUE)
  ss$k2_ring <- 127L; ss$k2_x_n <- 9L
  ss$group_design <- list(n = 9L, sizes = c(1L, 4L, 4L), q = 1L, ring = 127L)
  ss$glmm_effect_share <- "private"; ss$.hidden <- "private"
  expect_error(dsvertGLMMOffsetDS("expand", group = 1L, session_id = sid), "nfilter")
  expect_null(.S(sid)$glmm_effect_share)
  expect_null(.S(sid)$.hidden)
})
