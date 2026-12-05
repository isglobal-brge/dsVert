test_that("public shifts publish only a complete input vector", {
  sid <- paste0("shift-", sample.int(1e8,1L)); ss <- .S(sid)
  on.exit(.cleanup_session(sid),add=TRUE)
  ss$input <- gsub("[\r\n]","",jsonlite::base64_enc(raw(1025L*16L)))
  ss$output <- "previous complete value"
  local_mocked_bindings(
    .exact_gc_stage_share=function(...) invisible(NULL),
    .exact_gc_init_impl=function(...) list(state="running"),
    .exact_gc_consume_output=function(ss,key,operation_id,kind,operation,purpose,ring,shift,count,producer)
      list(share=gsub("[\r\n]","",jsonlite::base64_enc(raw(count*16L)))))
  first <- paste0("op_",strrep("1",32L)); second <- paste0("op_",strrep("2",32L))
  exactGCPublicShiftStartDS("input","output",1L,0L,1024L,1025L,first,sid)
  exactGCPublicShiftCommitDS(first,sid)
  expect_identical(ss$output,"previous complete value")
  expect_length(ss$.public_shift_batches$output$bytes,1024L*16L)
  exactGCPublicShiftStartDS("input","output",1L,1024L,1L,1025L,second,sid)
  exactGCPublicShiftCommitDS(second,sid)
  expect_length(jsonlite::base64_dec(ss$output),1025L*16L)
  expect_null(ss$.public_shift_batches$output)
})

test_that("public shifts refuse selected rows and erase the session", {
  for (shape in list(c(0L,1L),c(1L,11L))) {
    sid <- paste0("shift-",sample.int(1e8,1L));ss <- .S(sid)
    ss$input <- gsub("[\r\n]","",jsonlite::base64_enc(raw(12L*16L)))
    ss$.hidden <- "private"
    expect_error(exactGCPublicShiftStartDS("input","output",1L,
      shape[[1L]],shape[[2L]],12L,paste0("op_",strrep("3",32L)),sid),"complete vector")
    expect_null(.S(sid)$input)
    expect_null(.S(sid)$.hidden)
    .cleanup_session(sid)
  }
})
