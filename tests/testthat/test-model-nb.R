test_that("negative-binomial factors preserve the joint likelihood derivatives", {
  set.seed(93);n<-80L;x<-rnorm(n);z<-rnorm(n);o<-rnorm(n,sd=.2);w<-sample(1:3,n,replace=TRUE)
  theta<-2;y<-rnbinom(n,mu=2,size=theta);beta<-c(.3,.2,-.1);design<-cbind(1,x,z);eta<-drop(design%*%beta)+o;mu<-plogis(eta-log(theta))
  col<-function(name,site,id)list(name=name,site=site,factors=list(list(id=id,site=site,code=1L,column=1L)))
  plan<-list(formula="y~x+z+offset(o)",keys=list(A="A",B="B"),parameters=3L,
    columns=list(col("y","A","e1"),col("x","A","e2"),col("z","B","e3")),
    weight=list(id="e5",site="B",code=1L,column=1L))
  parents<-lapply(c('A','B'),function(site) {
    p<-new.env(parent=emptyenv());p$id<-'parent';p$plan<-plan;p$n<-n;p$site<-site;p$done<-1:2;p$alignment<-'aligned';p$family<-'negative.binomial'
    values<-if(site=='A')list(e1=y,e2=x) else list(e3=z,e4=o,e5=w)
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
    p$roles<-if(site=='A')list(e1='response',e2='predictor') else list(e3='predictor',e4='offset',e5='weight')
    p
  });names(parents)<-c('A','B')
  radius<-vapply(parents,function(p).model_score_bands(p,list(coefficients=beta,theta=theta))$radius,numeric(1))
  for(kind in c('score','information'))for(producer in c('totals','row')) {
    request<-list(model='test-pass',kind=kind,producer=producer,coefficients=beta,theta=theta,radius=radius,tolerance=1e-12)
    request$series<-.model_score_series(parents[[1]],request)$series
    request<-.vert_decode(.model_encode(request))
    out<-lapply(parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[['test-pass']]
    })
    if(producer=='row') {
      actual<-numeric();rows<-seq_len(n)
      for(g in out$A$row_groups) {
        branch<-out$A$row_branches[[g$branch]]
        left<-out$A$row_combine(g$branch,rows)
        protected<-Reduce(`+`,Map(function(i,z)out$B$row_factor(i,rows)*z,branch$inputs,left))
        for(k in g$outputs)actual[k]<-sum(protected*out[[g$owner]]$row_evaluate(k,rows))
      }
      expect_identical(out$A$row_graph,out$B$row_graph)
    } else {
    actual<-vapply(out[[1]]$layout,function(item)sum(vapply(item$components,function(parts) {
      a<-parts$A$id;b<-parts$B$id
      sum(.model_values(out$A,a,seq_len(n))[[1]]*.model_values(out$B,b,seq_len(n))[[1]])*out$A$scales[[a]]*out$B$scales[[b]]
    },numeric(1))),numeric(1))
    actual<-actual[vapply(out[[1]]$layout,function(item)item$name!='count#1',logical(1))]
    }
    pack<-function(h)unlist(lapply(1:3,function(i)h[i,seq_len(i)]))
    sp<-log1p(exp(eta)/theta)
    expected<-if(kind=='score')c(sum(w*(y+theta)*sp),drop(crossprod(design,w*(y+theta)*mu)),
      sum(w*sp),sum(w*(y+theta)*mu),sum(w*(lgamma(y+theta)-lgamma(theta)-lgamma(y+1))),
      sum(w*(digamma(theta)-digamma(y+theta))),0,sum(w*y*o),
      sum(w*((y+theta)*log1p(y/theta)-ifelse(y==0,0,y*log(y/theta))-lgamma(y+theta)+lgamma(theta)+lgamma(y+1)))) else
      c(pack(crossprod(design,design*(w*(y+theta)*mu*(1-mu)))),pack(crossprod(design,design*(w*mu))),
        drop(crossprod(design,w*mu)),drop(crossprod(design,w*(y+theta)*mu*(1-mu))),
        sum(w*(y+theta)*mu*(1-mu)),sum(w*mu),sum(w*(trigamma(theta)-trigamma(y+theta))))
    expect_equal(unname(actual),unname(expected),tolerance=1e-9)
    if(producer=="totals")for(fun in names(request$series))expect_lte(out[[1]]$approximation[fun],1e-12)
  }
})

test_that("NB admission checks design categories without treating moments as columns", {
  n<-1000L;rare<-as.numeric(seq_len(n)<=50L)
  col<-function(name,id)list(name=name,site="A",factors=list(list(id=id,site="A",code=1L,column=1L)))
  state<-new.env(parent=emptyenv());state$n<-n;state$site<-"A";state$family<-"negative.binomial"
  state$plan<-list(formula="y~rare",columns=list(col("y","y"),col("rare","rare")),keys=list(A="A",B="B"),parameters=2L,mode="score-gram")
  state$expressions<-list(y=list(one=matrix(rep(0:9,100),ncol=1)),rare=list(one=matrix(rare,ncol=1)))
  state$mask<-rep(TRUE,n);state$eligible<-700L;state$admitted<-TRUE
  state$eligibility<-list(eligible=rep(1,n),rare=rare,common=1-rare)
  state$private_counts<-list(c(eligible=700,rare=35,common=665))
  expect_silent(.model_products(state))
  expect_true(state$generic)
  expect_gt(length(state$values),2L)
})

test_that("catalogue factor evaluation retains small terms at cancellation", {
  evaluate<-function(x,c).Call("dsvert_series_values",as.double(x),as.double(c),PACKAGE="dsVert")
  expect_equal(evaluate(1,c(1e16,1,-1e16)),1)
  expect_equal(evaluate(c(-1,0,1),c(0,0,1)),c(1,-1,1))
  expect_equal(evaluate(numeric(),1),numeric())
  expect_error(evaluate(1.1,1),"outside its interval")
})
