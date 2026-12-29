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


test_that("wide information selects packing within its polynomial memory target", {
  expect_equal(dsVert:::.model_lanes(1000,40,21),4L)
  expect_equal(dsVert:::.model_lanes(100000,44),4L)
  expect_equal(dsVert:::.model_packing(1000,231,176,4),list(direct=TRUE,stride=4L))
  for(lanes in c(1L,3L,4L,8L))for(outputs in c(20L,176L,500L)) {
    n<-10000L;inputs<-23L;strides<-2^(0:13)
    resident<-8192*4*8*lanes*(4*(ceiling(outputs/strides)+1)+66)
    costs<-1+2*(ceiling(n*inputs/(8192/strides))+ceiling(outputs/strides)+1)
    galois_resident<-8192*4*8*lanes*(4*(outputs+1)+402)
    galois<-169+2*(ceiling(n*inputs/8192)+1)
    got<-dsVert:::.model_packing(n,inputs,outputs,lanes)
    allowed<-resident<=384*1024^2
    actual<-if(got$direct)costs[match(got$stride,strides)] else galois
    expect_equal(actual,min(costs[allowed],if(galois_resident<=384*1024^2)galois else Inf))
  }
  # A profile outside the working-state target is not a new feature limit.
  expect_true(dsVert:::.model_packing(1000,3,200,100)$direct)
})
