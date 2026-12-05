ar1_atomic_fixture <- function() {
  sid <- paste0('ar1-atomic-',sample.int(1e8,1L));ss <- .S(sid)
  ss$dsvert_gee_ar1_n <- 36L
  ss$dsvert_gee_ar1_owner <- TRUE
  ss$dsvert_gee_ar1_next_index <- rep(c(2:6,0L),6L) + rep(seq.int(0L,30L,6L),each=6L)
  ss$dsvert_gee_ar1_next_index[seq.int(6L,36L,6L)] <- 0L
  ss$dsvert_gee_ar1_prev_index <- rep(c(0L,1:5),6L) + rep(seq.int(0L,30L,6L),each=6L)
  ss$dsvert_gee_ar1_prev_index[seq.int(1L,31L,6L)] <- 0L
  ss$source <- gsub('[\r\n]','',jsonlite::base64_enc(raw(36L*16L)))
  list(sid=sid,ss=ss)
}

test_that('AR1 rejects selected-row publication and destroys the session', {
  f <- ar1_atomic_fixture();on.exit(.cleanup_session(f$sid),add=TRUE)
  expect_error(dsvertGEEAR1TransformShareDS('source','out','lead',1L,1L,
    session_id=f$sid,ring=127L,operation_id='ar1_one'),'block dimensions')
  expect_null(.S(f$sid)$source)
})

test_that('AR1 publishes only a complete authenticated transformation', {
  f <- ar1_atomic_fixture();ss <- f$ss
  on.exit(.cleanup_session(f$sid),add=TRUE)
  encode <- function(x) gsub('[\r\n]','',jsonlite::base64_enc(x))
  local_mocked_bindings(.callMpcTool=function(command,input_data,...) {
    if(command=='k2-fp-sum')return(list(sum_fp=encode(raw(16L))))
    if(command=='k2-fp-add')return(list(result=input_data$a))
    stop('Unexpected command')
  })
  for(start in c(1L,17L,33L)) {
    count <- min(16L,37L-start)
    op <- paste0('ar1_',start)
    dsvertGEEAR1TransformShareDS('source','out','lead',start,count,
      session_id=f$sid,ring=127L,operation_id=op)
    expect_null(ss$out)
    expect_silent(.dsvert_ar1_operand(ss,TRUE,op,'.__ar1_choices',36L*count,127L))
    ss$.__ar1_cross <- encode(raw(36L*count*16L))
    .dsvert_ar1_product(ss,ss$.__ar1_cross)
    result <- dsvertGEEAR1TransformCommitDS(f$sid)
    expect_identical(result$complete,start==33L)
  }
  expect_length(jsonlite::base64_dec(ss$out),36L*16L)
  expect_null(ss$.ar1_transform_batch)
})

test_that('AR1 refuses a forged product and changed source', {
  for (mutation in c('product','source')) {
    f <- ar1_atomic_fixture();ss <- f$ss
    dsvertGEEAR1TransformShareDS('source','out','lead',1L,16L,
      session_id=f$sid,ring=127L,operation_id='ar1_staged')
    ss$.__ar1_cross <- gsub('[\r\n]','',jsonlite::base64_enc(raw(36L*16L*16L)))
    if(mutation=='source') {
      .dsvert_ar1_product(ss,ss$.__ar1_cross)
      ss$source <- jsonlite::base64_enc(c(as.raw(1L),raw(36L*16L-1L)))
    }
    expect_error(dsvertGEEAR1TransformCommitDS(f$sid),
      if(mutation=='source')'snapshot changed' else 'not authenticated')
    expect_null(.S(f$sid)$source)
    .cleanup_session(f$sid)
  }
})
