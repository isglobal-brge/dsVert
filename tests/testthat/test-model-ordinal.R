test_that("ordinal factors and rows reproduce every cutpoint contribution", {
  set.seed(87);n<-120L;x<-rnorm(n);z<-rnorm(n);o<-rnorm(n,sd=.1);w<-runif(n,.7,1.3)
  y<-sample(1:4,n,replace=TRUE);beta<-c(0,.3,-.2);cuts<-c(-.8,.5,1.8);design<-cbind(1,x,z)
  col<-function(name,site,id)list(name=name,site=site,factors=list(list(id=id,site=site,code=1L,column=1L)))
  plan<-list(formula="y~x+z+offset(o)",keys=list(A="A",B="B"),parameters=5L,levels=as.list(letters[1:4]),
    columns=list(col("y","A","e1"),col("x","A","e2"),col("z","B","e3")),weight=list(id="e5",site="B",code=1L,column=1L))
  parents<-setNames(lapply(c("A","B"),function(site) {
    p<-new.env(parent=emptyenv());p$id<-"test";p$plan<-plan;p$n<-n;p$site<-site;p$done<-1:2;p$alignment<-"aligned";p$family<-"ordinal"
    values<-if(site=="A")list(e1=y,e2=x) else list(e3=z,e4=o,e5=w)
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
    p$roles<-if(site=="A")list(e1="response",e2="predictor") else list(e3="predictor",e4="offset",e5="weight");p
  }),c("A","B"))
  eta<-drop(design%*%beta)+o;active<-sapply(1:3,function(j)as.numeric(y==j|y==j+1))
  v<-sapply(cuts,function(a)a-eta);q<-plogis(v)
  for(kind in c("constants","gradient","objective","information"))for(producer in c("totals","row")) {
    request<-list(model="ordinal-test",coefficients=beta,cutpoints=cuts,kind=kind,tolerance=1e-14,producer=producer)
    if(kind!="constants") {
      bands<-lapply(parents,function(p).model_score_bands(p,request))
      request$radius<-lapply(1:3,function(j)lapply(bands,function(b)b$radius[[j]]))
      request$series<-.model_score_series(parents$A,request)$series
    }
    request<-.vert_decode(.model_encode(request))
    out<-lapply(parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[["ordinal-test"]]
    })
    if(producer=="row") {
      actual<-numeric();rows<-seq_len(n)
      for(g in out$A$row_groups) {
        branch<-out$A$row_branches[[g$branch]]
        left<-out$A$row_combine(g$branch,rows)
        protected<-Reduce(`+`,Map(function(i,z)out$B$row_factor(i,rows)*z,branch$inputs,left))
        for(j in g$outputs)actual[j]<-sum(protected*out[[g$owner]]$row_evaluate(j,rows))
      }
      expect_identical(out$A$row_graph,out$B$row_graph)
    } else {
      layout<-Filter(function(item)item$name!="count#1",out$A$layout)
      actual<-vapply(layout,function(item)sum(vapply(item$components,function(parts) {
        a<-parts$A$id;b<-parts$B$id
        sum(.model_values(out$A,a,seq_len(n))[[1]]*.model_values(out$B,b,seq_len(n))[[1]])*out$A$scales[[a]]*out$B$scales[[b]]
      },numeric(1))),numeric(1))
    }
    expected<-switch(kind,
      constants=c(vapply(1:4,function(j)sum(w*(y==j)),numeric(1)),drop(crossprod(design,w*(y<=3))),0,sum(w*(y<=3)*o)),
      gradient=unlist(lapply(1:3,function(j)drop(crossprod(design,w*active[,j]*q[,j])))),
      objective=colSums(w*active*(pmax(v,0)+log1p(exp(-abs(v))))),
      information={
        curvature<-w*active*q*(1-q);h<-crossprod(design[,-1],design[,-1]*rowSums(curvature))
        c(h[1,1],h[2,1],h[2,2],unlist(lapply(1:3,function(j)drop(crossprod(design,curvature[,j])))))
      })
    expect_equal(unname(actual),unname(expected),tolerance=1e-10)
  }
})

test_that("ordinal admission drops absent levels and counts every cutpoint", {
  state<-new.env(parent=emptyenv());state$family<-"ordinal"
  state$raw<-list(e1=ordered(c("low","middle","high",NA),levels=c("low","absent","middle","high")),e2=c(2,3,5,7))
  state$roles<-list(e1="response",e2="predictor");state$mask<-c(TRUE,TRUE,TRUE,FALSE)
  state$contrast_options<-c("contr.treatment","contr.poly")
  state$private_counts<-list(c(eligible=3L,`e1:1`=1L,`e1:2`=0L,`e1:3`=1L,`e1:4`=1L))
  state$admission_plan<-list(formula="y~x",metadata=list(
    e1=list(factor=FALSE,one=list(""),two=list(""),levels=as.list(paste0("level",1:4))),
    e2=list(factor=FALSE,one=list(""),two=list(""))))
  expect_equal(.model_admission_parameters(state),3L)
  .model_admission_basis(state)
  expect_identical(state$metadata$e1$levels,as.list(c("low","middle","high")))
  expect_equal(drop(state$expressions$e1$one),c(1,2,3,0))
  state$private_counts[[1]]["e1:3"]<-0L
  expect_error(.model_admission_basis(state),"three admitted levels")
})

test_that("complete-cohort ordinal preparation retains numeric codes and ordered labels", {
  d<-data.frame(y=ordered(rep(letters[1:3],each=20)),age=seq_len(60)+20)
  attr(d,"dsvert.alignment")<-list(id="aligned")
  storage<-new.env(parent=emptyenv())
  testthat::local_mocked_bindings(.aligned_data=function(...)d,.session_storage=function()storage,.package="dsVert")
  request<-list(family="ordinal",expressions=list(list(id="e1",text="y",role="response"),list(id="e2",text="age",role="predictor")))
  out<-vertModelDS("D","ordinal-complete","prepare",.model_encode(request))
  expect_identical(storage$.models[["ordinal-complete"]]$metadata,out$expressions)
  expect_false(out$expressions$e1$factor)
  expect_identical(unlist(out$expressions$e1$levels),letters[1:3])
  expect_equal(drop(storage$.models[["ordinal-complete"]]$expressions$e1$one),as.numeric(d$y))
})
