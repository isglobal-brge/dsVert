survival_fixture <- function(n=150L) {
  set.seed(77);x<-rnorm(n);z<-rnorm(n);o<-rnorm(n,sd=.1);w<-sample(1:3,n,replace=TRUE)
  time<-round(rexp(n,exp(-1+.3*x-.2*z))+.05,2);event<-rbinom(n,1,.8);breaks<-c(.5,1.2,2.5)
  period<-.model_survival_periods(time,breaks)
  col<-function(name,site,id)list(name=name,site=site,factors=list(list(id=id,site=site,code=1L,column=1L)))
  plan<-list(formula="event~x+z+offset(o)",keys=list(A="A",B="B"),parameters=6L,breaks=as.list(breaks),periods=4L,
    columns=list(col("event","A","e1"),col("x","A","e2"),col("z","B","e3")),weight=list(id="e5",site="B",code=1L,column=1L))
  parents<-setNames(lapply(c("A","B"),function(site) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-site;p$done<-1:2;p$alignment<-"aligned"
    p$family<-"survival";p$periods<-4L
    values<-if(site=="A")list(e1=event,e2=x,e6=time) else list(e3=z,e4=o,e5=w)
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
    p$roles<-if(site=="A")list(e1="response",e2="predictor",e6="time") else list(e3="predictor",e4="offset",e5="weight")
    if(site=="A")p$survival_period<-period
    p
  }),c("A","B"))
  list(parents=parents,x=x,z=z,o=o,w=w,time=time,event=event,period=period,breaks=breaks,n=n)
}

survival_totals <- function(out,n) {
  layout<-Filter(function(item)item$name!="count#1",out$A$layout)
  vapply(layout,function(item)sum(vapply(item$components,function(parts) {
    a<-parts$A$id;b<-parts$B$id
    sum(.model_values(out$A,a,seq_len(n))[[1]]*.model_values(out$B,b,seq_len(n))[[1]])*out$A$scales[[a]]*out$B$scales[[b]]
  },numeric(1))),numeric(1))
}

test_that("survival periods follow survSplit intervals", {
  expect_identical(.model_survival_periods(c(.2,1,1.0001,2,3.5),c(1,2,3)),c(1L,1L,2L,2L,4L))
  expect_error(.model_survival_breaks(c(2,1)),"increasing")
  expect_error(.model_survival_breaks(c(0,1)),"positive")
})

test_that("period factors reproduce the person-period logistic likelihood", {
  f<-survival_fixture();n<-f$n;k<-4L;beta<-c(0,.3,-.2);alpha<-c(-1.2,-.8,-.5,-.1)
  design<-cbind(1,f$x,f$z);eta<-drop(design%*%beta)+f$o
  risk<-sapply(1:k,function(j)as.numeric(f$period>=j));death<-sapply(1:k,function(j)as.numeric(f$period==j&f$event==1))
  v<-sapply(alpha,function(a)a+eta);q<-plogis(v);w<-f$w
  for(kind in c("constants","gradient","objective","information"))for(producer in c("totals","row")) {
    request<-list(model="survival-test",coefficients=beta,periods=alpha,kind=kind,tolerance=1e-14,producer=producer)
    if(kind!="constants") {
      bands<-lapply(f$parents,function(p).model_score_bands(p,request))
      # A common rectangle lets the other owner share its period factors.
      common<-lapply(bands,function(b)max(unlist(b$radius)))
      request$radius<-lapply(1:k,function(j)common)
      request$series<-.model_score_series(f$parents$A,request)$series
    }
    request<-.vert_decode(.model_encode(request))
    out<-lapply(f$parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[["survival-test"]]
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
    } else actual<-survival_totals(out,n)
    if(producer=="totals"&&kind=="gradient") {
      shared<-unique(unlist(lapply(out$A$layout,function(item)vapply(item$components,function(z)z$B$id,character(1)))))
      distinct<-unique(unlist(lapply(out$A$layout,function(item)vapply(item$components,function(z)z$A$id,character(1)))))
      expect_lt(length(shared),length(distinct))
    }
    events<-as.numeric(f$event==1)
    expected<-switch(kind,
      constants=c(colSums(w*death),colSums(w*risk),sum(f$period),drop(crossprod(design,w*events)),0,sum(w*events*f$o)),
      gradient=unlist(lapply(1:k,function(j)drop(crossprod(design,w*risk[,j]*q[,j])))),
      objective=colSums(w*risk*(pmax(v,0)+log1p(exp(-abs(v))))),
      information={
        curvature<-w*risk*q*(1-q);h<-crossprod(design[,-1],design[,-1]*rowSums(curvature))
        c(h[1,1],h[2,1],h[2,2],unlist(lapply(1:k,function(j)drop(crossprod(design,curvature[,j])))))
      })
    expect_equal(unname(actual),unname(expected),tolerance=1e-10)
  }
})

test_that("survival admission counts risk sets, events and survivors per period", {
  n<-40L;state<-new.env(parent=emptyenv());state$n<-n;state$family<-"survival";state$mask<-rep(c(TRUE,FALSE),c(36,4))
  state$roles<-list(e1="response",e2="time")
  state$raw<-list(e1=rep(c(1,0),20),e2=rep(c(.5,1.5,2.5,3.5),10))
  state$eligibility<-list(eligible=as.numeric(state$mask))
  .model_survival_admission(state,c(1,2,3))
  expect_true(all(paste0(c("risk:","event:","survive:"),rep(1:4,each=3))%in%names(state$eligibility)))
  expect_equal(sum(state$eligibility$`risk:1`),36);expect_equal(sum(state$eligibility$`risk:4`),9)
  expect_equal(state$eligibility$`risk:2`-state$eligibility$`event:2`,state$eligibility$`survive:2`)
  counts<-vapply(names(state$eligibility),function(k)as.integer(sum(state$eligibility[[k]])),integer(1))
  state$private_counts<-list(counts)
  # Times alternate events by row: periods 1 and 3 hold only events, 2 and 4 only censoring.
  expect_error(.model_survival_counts(state,c(1,2,3)),"no events or no survivors")
  state$raw$e1<-rep(c(1,1,0,0),10);state$eligibility<-list(eligible=as.numeric(state$mask))
  .model_survival_admission(state,c(1,2,3))
  state$private_counts<-list(vapply(names(state$eligibility),function(k)as.integer(sum(state$eligibility[[k]])),integer(1)))
  expect_error(.model_survival_counts(state,c(1,2,3)),"no events or no survivors")
  state$raw$e2<-rep(c(.5,1.5,1.7,.7),10);state$eligibility<-list(eligible=as.numeric(state$mask))
  .model_survival_admission(state,c(1,2,3))
  state$private_counts<-list(vapply(names(state$eligibility),function(k)as.integer(sum(state$eligibility[[k]])),integer(1)))
  expect_identical(.model_survival_counts(state,c(1,2,3)),2L);expect_identical(state$periods,2L)
  state$roles<-list(e1="response");expect_error(.model_survival_admission(state,1),"one owner")
  state$roles<-list(e1="response",e2="time");state$raw$e2[1]<- -1
  expect_error(.model_survival_admission(state,c(1,2,3)),"positive")
})

test_that("complementary log-log periods reproduce the person-period likelihood", {
  f<-survival_fixture();n<-f$n;k<-4L;beta<-c(0,.3,-.2);alpha<-c(-1.6,-1.1,-.9,-.5)
  for(site in names(f$parents))f$parents[[site]]$plan$link<-"cloglog"
  design<-cbind(1,f$x,f$z);eta<-drop(design%*%beta)+f$o;w<-f$w
  risk<-sapply(1:k,function(j)as.numeric(f$period>=j));death<-sapply(1:k,function(j)as.numeric(f$period==j&f$event==1))
  v<-sapply(alpha,function(a)a+eta);u<-exp(v)
  for(kind in c("gradient","objective","information","observed"))for(producer in c("totals","row")) {
    request<-list(model="cloglog-test",coefficients=beta,periods=alpha,kind=kind,tolerance=1e-13,producer=producer)
    bands<-lapply(f$parents,function(p).model_score_bands(p,request))
    common<-lapply(bands,function(b)max(unlist(b$radius)))
    request$radius<-lapply(1:k,function(j)common)
    request$series<-.model_score_series(f$parents$A,request)$series
    expect_true(all(grepl("^c",names(request$series))))
    request<-.vert_decode(.model_encode(request))
    out<-lapply(f$parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[["cloglog-test"]]
    })
    if(producer=="row") {
      actual<-numeric();rows<-seq_len(n)
      for(g in out$A$row_groups) {
        branch<-out$A$row_branches[[g$branch]]
        left<-out$A$row_combine(g$branch,rows)
        protected<-Reduce(`+`,Map(function(i,z)out$B$row_factor(i,rows)*z,branch$inputs,left))
        for(j in g$outputs)actual[j]<-sum(protected*out[[g$owner]]$row_evaluate(j,rows))
      }
    } else actual<-survival_totals(out,n)
    exact<-w*(risk-death)*u
    block<-function(curvature) {
      h<-crossprod(design[,-1],design[,-1]*rowSums(curvature))
      c(h[1,1],h[2,1],h[2,2],unlist(lapply(1:k,function(j)drop(crossprod(design,curvature[,j])))))
    }
    # The observed information: u without the event, the series on event rows.
    observed<-exact+w*death*u*((u-1)*exp(u)+1)/expm1(u)^2
    expected<-switch(kind,
      gradient=c(unlist(lapply(1:k,function(j)drop(crossprod(design,exact[,j])))),
        unlist(lapply(1:k,function(j)drop(crossprod(design,w*death[,j]*u[,j]/expm1(u[,j])))))),
      objective=c(colSums(exact),colSums(w*death*(-log(-expm1(-u))))),
      information=block(w*risk*u^2/expm1(u)),
      observed=c(block(w*risk*u^2/expm1(u)),block(observed)))
    expect_equal(unname(actual),unname(expected),tolerance=1e-10)
  }
  f$parents$A$plan$link<-NULL
  expect_error(.model_survival_kinds(f$parents$A,"observed"),"complementary log-log")
})
