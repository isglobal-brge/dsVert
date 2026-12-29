test_that("grouped bases preserve rows and enforce local group thresholds", {
  D<-data.frame(g=rep(c("a","b","c"),each=5),groups=seq_len(15),basis=seq_len(15),one=seq_len(15))
  x<-.model_expression("groups(g)",D)
  expect_equal(unname(colSums(x)),rep(5,3))
  expect_equal(unname(rowSums(x)),rep(1,15))
  expect_equal(.model_expression("groups",D),D$groups)
  expect_equal(.model_expression("basis",D),D$basis)
  expect_equal(.model_expression("one",D),D$one)
  D$g[1]<-"rare"
  expect_error(.model_expression("groups(g)",D),"Cannot evaluate")
})
