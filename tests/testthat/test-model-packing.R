test_that("coefficient layout minimizes complete polynomial traffic", {
  for(n in c(1L,1000L,8191L,8192L,8193L,100000L))for(inputs in c(1L,3L,30L))for(outputs in c(1L,6L,60L,200L)) {
    got<-dsVert:::.model_packing(n,inputs,outputs)
    strides<-2^(0:13)
    costs<-1+2*(ceiling(n*inputs/(8192/strides))+ceiling(outputs/strides)+1)
    galois<-169+2*(ceiling(n*inputs/8192)+1)
    actual<-if(got$direct)costs[match(got$stride,strides)] else galois
    expect_equal(actual,min(costs,galois))
  }
  expect_equal(dsVert:::.model_packing(1000L,3L,6L),list(direct=TRUE,stride=2L))
  expect_false(dsVert:::.model_packing(100000L,30L,200L)$direct)
})
