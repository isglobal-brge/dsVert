test_that("private native counts are retained and removed from endpoint replies", {
  testthat::local_mocked_bindings(.callMpcTool=function(...)list(counts=list(26,13,13),message="sealed-peer-message"),.package="dsVert")
  state<-new.env(parent=emptyenv());state$admission_plan<-list(session="session")
  state$admission_jobs<-c("job1","job2");state$private_counts<-vector("list",2)
  state$spec<-list(Counts=list("eligible","e1:1","e1:2"))
  reply<-.model_admission(state,"unmask-counts",list(direction=1L,message="sealed-masks"),0L,"",emptyenv())
  expect_identical(reply,list(message="sealed-peer-message"))
  expect_identical(state$private_counts[[1]],c(eligible=26L,`e1:1`=13L,`e1:2`=13L))
})

test_that("statistical children inherit the cohort but do not own admission jobs", {
  parent<-new.env(parent=emptyenv());parent$mask<-c(TRUE,FALSE,TRUE);parent$eligible<-2L
  parent$admitted<-TRUE;parent$grant<-"grant";parent$root<-"root";parent$admission_plan<-list(session="session")
  parent$jobs<-c("grant","other-grant");child<-new.env(parent=emptyenv())
  .model_inherit_admission(parent,child)
  expect_identical(child$mask,parent$mask);expect_identical(child$grant,parent$grant)
  expect_identical(child$eligible,2L);expect_null(child$jobs)
})

test_that("factor bases preserve custom contrasts and pin default contrast options", {
  f<-factor(rep(c("a","b","c"),2));attr(f,"contrasts")<-contr.sum(3)
  b<-.model_basis(f,c("contr.treatment","contr.poly"))
  expect_equal(unname(b$one),unname(model.matrix(~f)[,-1,drop=FALSE]))
  expect_identical(b$metadata$one,list("1","2"))
  expect_identical(paste0("f",unlist(b$metadata$one)),colnames(model.matrix(~f))[-1])
  g<-factor(rep(c("a","b","c"),2))
  custom<-.model_basis(g,c("contr.sum","contr.poly"))
  expect_equal(unname(custom$one),unname(b$one))
})

test_that("private derived columns reuse admitted partitions and preserve tab checks", {
  testthat::local_mocked_bindings(
    .dsvert_disclosure_settings=function()list(nfilter.tab=3L),
    .dsvert_guard_matrix_release=function(...)invisible(TRUE),.package="dsVert")
  state<-new.env(parent=emptyenv());state$n<-12L;state$eligible<-8L
  state$mask<-rep(TRUE,12);state$plan<-list(parameters=2L)
  state$eligibility<-list(eligible=rep(1,12),level=rep(c(1,0),each=6))
  state$private_counts<-list(c(eligible=8L,level=4L))
  expect_true(.model_guard_products(state,list(rep(c(2,5),each=6))))
  expect_true(.model_guard_products(state,list(c(rep(0,6),1:6))))
  state$eligible<-6L;state$private_counts<-list(c(eligible=6L,level=3L))
  expect_true(.model_guard_products(state,list(c(rep(0,6),1:6))))
  state$private_counts<-list(c(eligible=6L,level=1L))
  expect_error(.model_guard_products(state,list(rep(c(2,5),each=6))),"nfilter.tab")
  expect_error(.model_guard_products(state,list(c(rep(0,6),1:6))),"joint derived-category")
})
