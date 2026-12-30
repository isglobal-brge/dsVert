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

test_that("logistic products of local binary indicators are admitted as joint cells", {
  testthat::local_mocked_bindings(
    .dsvert_disclosure_settings=function()list(nfilter.tab=3L),
    .dsvert_guard_matrix_release=function(...)invisible(TRUE),.package="dsVert")
  n<-24L;y<-rep(c(0,1),12);g<-rep(c(1,1,2,2,2,2),4)
  state<-new.env(parent=emptyenv());state$n<-n;state$mask<-c(rep(TRUE,20),rep(FALSE,4));state$plan<-list(parameters=2L)
  state$roles<-list(e1="response",e2="predictor",e3="weight")
  state$eligibility<-list(eligible=as.numeric(state$mask),`e1:1:1`=as.numeric(state$mask&y==0),`e1:1:2`=as.numeric(state$mask&y==1),
    `e2:1`=as.numeric(state$mask&g==1),`e2:2`=as.numeric(state$mask&g==2))
  .model_cross_categories(state)
  expect_setequal(setdiff(names(state$eligibility),c("eligible","e1:1:1","e1:1:2","e2:1","e2:2")),
    c("e1:1:1*e2:1","e1:1:1*e2:2","e1:1:2*e2:1","e1:1:2*e2:2"))
  product<-ifelse(state$mask,y*(g==2),0)
  counts<-vapply(state$eligibility,function(v)as.integer(sum(v)),integer(1))
  state$eligible<-counts[["eligible"]];state$private_counts<-list(counts)
  expect_true(.model_guard_products(state,list(product)))
  # A cell below nfilter.tab is refused, as for any admitted category.
  y[1:20]<-0;y[3]<-1;state$eligibility$`e1:1:2*e2:2`<-as.numeric(state$mask&y==1&g==2)
  counts<-vapply(state$eligibility,function(v)as.integer(sum(v)),integer(1));state$private_counts<-list(counts)
  expect_error(.model_guard_products(state,list(ifelse(state$mask,y*(g==2),0))),"nfilter.tab")
})

test_that("one-owner table runs count local level combinations; cross-owner level runs are refused", {
  n<-30L;x<-factor(rep(c("a","b","c"),10));z<-factor(rep(c("u","v"),15))
  state<-new.env(parent=emptyenv());state$n<-n;state$family<-"table";state$mask<-c(rep(TRUE,27),rep(FALSE,3))
  state$roles<-list(e1="predictor",e2="predictor");state$raw<-list(e1=x,e2=z)
  state$eligibility<-list(eligible=as.numeric(state$mask))
  for(id in c("e1","e2"))for(k in seq_len(nlevels(state$raw[[id]])))
    state$eligibility[[sprintf("%s:%d",id,k)]]<-as.numeric(state$mask&as.integer(state$raw[[id]])==k)
  expect_error(.model_table_categories(state,list(list(id="e2",level=2L))),"protected comparison that keeps small cells hidden")
  expect_false(any(grepl("^table:",names(state$eligibility))))
  .model_table_categories(state)
  combos<-grep("^table:",names(state$eligibility),value=TRUE)
  expect_length(combos,6L)
  expect_equal(state$eligibility[["table:e1=2:e2=1"]],as.numeric(state$mask&x=="b"&z=="u"))
  expect_identical(state$table_ids,c("e1","e2"))
  state$raw$e1<-as.numeric(x);expect_error(.model_table_categories(state),"factors")
})

test_that("fractional count responses are refused on the complete-cohort and admission paths", {
  # The negative binomial certificate's third-derivative envelope is proved for
  # integer counts; Poisson's likelihood constants need them too.
  storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
  testthat::local_mocked_bindings(.session_storage=function()storage,.package="dsVert")
  D<-data.frame(y=c(0,1,2.5,3,1,0,2,4),x=seq(-1,1,length.out=8))
  attr(D,"dsvert.alignment")<-list(id="alignment-test")
  expressions<-list(list(id="e1",text="y",role="response"),list(id="e2",text="x",role="predictor"))
  for(family in c("poisson","negative.binomial")) {
    request<-list(family=family,expressions=expressions)
    expect_error(vertModelDS("D",paste0("complete-",family),"prepare",.model_encode(request)),
      "nonnegative integer counts")
    request$na.action<-"na.omit"
    expect_error(vertModelDS("D",paste0("joint-",family),"prepare-joint",.model_encode(request)),
      "nonnegative integer counts")
  }
  expect_length(ls(storage$.models),0L)
})
