test_that("dsBase defaults and option precedence are used without a bypass", {
  withr::local_options(list(nfilter.glm=NULL, nfilter.tab=NULL, nfilter.subset=NULL,
    default.nfilter.glm=NULL, default.nfilter.tab=NULL, default.nfilter.subset=NULL,
    dsvert.allow_high_dim_aggregates=TRUE))
  expect_equal(.dsvert_disclosure_settings(), list(nfilter.glm=.33,nfilter.tab=3,nfilter.subset=3))
  expect_error(.dsvert_guard_matrix_release(100,34), "Model has too many parameters")
  expect_invisible(.dsvert_guard_matrix_release(100,33))
  withr::local_options(list(default.nfilter.glm=.2, default.nfilter.tab=4))
  expect_error(.dsvert_guard_matrix_release(100,21), "Model has too many parameters")
  withr::local_options(list(nfilter.glm=.4, nfilter.tab=5))
  expect_invisible(.dsvert_guard_matrix_release(100,40))
  expect_equal(.dsvert_disclosure_settings()$nfilter.tab,5)
})
test_that("owners reject rare factors, numeric binary columns and outcomes", {
  withr::local_options(list(nfilter.glm=.33,nfilter.tab=3,nfilter.subset=3))
  for (x in list(factor(c('a',rep('b',99))), c(1,rep(0,99)), c(2,rep(7,99)), c(TRUE,rep(FALSE,99)))) {
    expect_error(.dsvert_guard_model(data.frame(x=x),3), "filter threshold")
    expect_error(.dsvert_guard_model(data.frame(y=x),3,response='y'), "y vector")
  }
  expect_invisible(.dsvert_guard_model(data.frame(x=factor(rep(c('a','b'),each=50),levels=c('a','b','unused'))),3))
  expect_error(.dsvert_guard_model(data.frame(x=1:100),3,keep=c(TRUE,TRUE,rep(FALSE,98))),"nfilter.subset")
  expect_error(.dsvert_guard_model(data.frame(x=c(1,NA,3:100)),3),"Incomplete")
  expect_error(.dsvert_guard_model(data.frame(x=c(1,Inf,3:100)),3),"Non-finite")
  expect_error(.dsvert_guard_model(data.frame(x=1:100),34),"too many parameters")
})
test_that("malformed settings cannot disable disclosure controls", {
  for (x in list(NA_real_,NaN,Inf,-1,0,1,'invalid',numeric(),c(.1,.2))) {
    withr::local_options(list(nfilter.glm=x))
    expect_error(.dsvert_disclosure_settings(),"Invalid .*disclosure setting")
  }
  withr::local_options(list(nfilter.glm=.33,nfilter.tab=1.5))
  expect_error(.dsvert_disclosure_settings(),"Invalid .*disclosure setting")
})

test_that("matrix admission checks global dimension and reserved binary columns", {
  withr::local_options(list(nfilter.glm = .33, nfilter.tab = 3,
    nfilter.subset = 3, dsvert.skip_internal_binary_check = TRUE))
  x <- matrix(seq_len(100), ncol = 1, dimnames = list(NULL, "x"))
  expect_error(.check_glm_disclosure(x, p_total = 34), "too many parameters")
  expect_true(.check_glm_disclosure(x, p_total = 33))
  x[, 1] <- c(1, rep(0, 99))
  for (name in c("dsvertlmmint", "__dsvert_lmm_int")) {
    colnames(x) <- name
    expect_error(.check_glm_disclosure(x), "filter threshold")
  }
})

test_that("numeric strings from DataSHIELD profiles follow dsBase coercion", {
  withr::local_options(list(nfilter.glm = "0.33", nfilter.tab = "3", nfilter.subset = "3"))
  expect_equal(.dsvert_disclosure_settings(), list(nfilter.glm = .33, nfilter.tab = 3, nfilter.subset = 3))
  expect_invisible(.dsvert_guard_matrix_release(100, 33))
  expect_error(.dsvert_guard_matrix_release(100, 34), "too many parameters")
})
