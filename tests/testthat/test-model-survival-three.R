survival_three_parents <- function(n,x,time,event,weight=NULL,mask=NULL,eligible=NULL) {
  sites<-c("A","B","C");breaks<-c(1,2);periods<-1L+findInterval(time,breaks,left.open=TRUE)
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  plan<-list(formula="event~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=6L,
    columns=c(list(column("event","A")),lapply(1:3,function(j)column(paste0("x",j),sites[j]))))
  if(!is.null(weight))plan$weight<-list(id="w",site="B",code=1L,column=1L)
  setNames(lapply(1:3,function(j) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[j]
    p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
    p$alignment<-"aligned";p$family<-"survival";p$periods<-3L
    id<-paste0("x",j);values<-setNames(list(x[,j]),id);p$roles<-setNames(list("predictor"),id)
    if(j==1L){values$event<-event;p$roles$event<-"response";p$survival_period<-periods}
    if(j==2L&&!is.null(weight)){values$w<-weight;p$roles$w<-"weight"}
    if(!is.null(mask)) {
      p$mask<-mask[[j]];p$admitted<-TRUE;p$eligible<-eligible
      values<-lapply(values,function(v){v[!p$mask]<-0;v})
      if(j==1L)p$survival_period[!p$mask]<-0L
    }
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)));p
  }),sites)
}

# Plaintext simulation of the three-owner graph: C's inputs, B's branches and
# A's combinations, as in test-model-row3.R.
survival_three_totals <- function(states,prepared) {
  rows<-seq_len(states$A$row_total);actual<-numeric()
  branches<-lapply(seq_along(states$B$row_branches),function(b) {
    br<-states$B$row_branches[[b]]
    Reduce(`+`,Map(function(i,w)states$C$row_factor(i,rows)*w,br$inputs,states$B$row_combine(b,rows)))
  })
  for(g in states$A$row_groups) {
    co<-states$A$row_combos[[g$combo]]
    protected<-Reduce(`+`,Map(`*`,branches[co$branches],states$A$row_combine2(g$combo,rows)))
    for(k in g$outputs)actual[k]<-sum(protected*states[[g$owner]]$row_evaluate(k,rows))
  }
  actual
}

test_that("three-owner survival passes reproduce every period's score, objective and information", {
  set.seed(1231);n<-150L;x<-matrix(rnorm(n*3),n,3);time<-rexp(n,.5)+.1;event<-rbinom(n,1,.7)
  w<-runif(n,.5,2);sites<-c("A","B","C")
  masks<-list(A=seq_len(n)%%7!=0,B=seq_len(n)%%5!=1,C=rep(TRUE,n));joint<-Reduce(`&`,masks)
  for(private in c(FALSE,TRUE)) {
    parents<-if(private)survival_three_parents(n,x,time,event,w,masks,sum(joint)) else survival_three_parents(n,x,time,event,w)
    keep<-if(private)joint else rep(TRUE,n)
    beta<-c(0,.2,-.15,.1);alpha<-c(-1.2,-.6,-.3)
    period<-ifelse(keep,parents$A$survival_period,0L);design<-cbind(1,x)
    radius<-Reduce(pmax,lapply(1:3,function(j)vapply(parents,function(p).model_survival_predictor(p,list(periods=alpha,coefficients=beta),j)$radius,numeric(1))))
    for(kind in c("gradient","objective","information")) {
      request<-list(model="survival-three",kind=kind,coefficients=beta,periods=alpha,producer="row",radius=rep(list(radius),3),tolerance=1e-10)
      request$series<-.model_survival_series(parents$A,request)$series
      prepared<-list()
      states<-lapply(parents,function(p) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        prepared[[p$site]]<<-.model_score_pass(p,request,storage)
        storage$.models[["survival-three"]]
      })
      for(s in sites)expect_identical(prepared[[s]]$groups,prepared$A$groups)
      actual<-survival_three_totals(states,prepared)
      eta<-drop(design%*%beta)
      by<-function(j,f)(period>=j)*w*f(eta+alpha[j])*keep
      expected<-switch(kind,
        gradient=c(vapply(1:3,function(j)sum(by(j,plogis)),numeric(1)),drop(crossprod(design[,-1],Reduce(`+`,lapply(1:3,function(j)by(j,plogis)))))),
        objective=sum(vapply(1:3,function(j)sum(by(j,function(t)log1p(exp(t)))),numeric(1))),
        information={
          info<-function(t)plogis(t)*(1-plogis(t));total<-Reduce(`+`,lapply(1:3,function(j)by(j,info)))
          h<-crossprod(design[,-1]*sqrt(total))
          c(unlist(lapply(1:3,function(i)h[i,seq_len(i)])),unlist(lapply(1:3,function(j)drop(crossprod(design,by(j,info))))))
        })
      expect_equal(actual,unname(expected),tolerance=1e-8)
      # The time owner's at-risk indicators and shifts leave B and C one input
      # and one branch set per function, shared by the periods.
      if(kind!="objective"){expect_length(states$C$row_inputs,1L);expect_identical(prepared$A$inputs,1L)}
    }
    # Constants as content-named chain products, through every owner.
    request<-list(model="survival-constants",kind="constants",coefficients=rep(0,4),periods=rep(0,3))
    states<-lapply(parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      out<-.model_score_pass(p,request,storage);expect_identical(out$groups,.model_score_pass(p,
        modifyList(request,list(model="survival-constants-2")),storage)$groups)
      storage$.models[["survival-constants"]]
    })
    actual<-numeric()
    for(g in states$A$chain_groups)for(j in seq_along(g$outputs)) {
      factors<-lapply(sites,function(s)states[[s]]$chain_factor(g,seq_len(n),if(s==g$last)g$indices[[j]] else NULL))
      actual[g$outputs[j]]<-sum(Reduce(`*`,factors))
    }
    events<-keep*(period>0&event==1)
    expected<-c(vapply(1:3,function(j)sum(keep*w*(period==j&event==1)),numeric(1)),vapply(1:3,function(j)sum(keep*w*(period>=j)),numeric(1)),
      sum(keep*period),drop(crossprod(design,w*events)),0,0,0)
    expect_equal(actual,unname(expected),tolerance=1e-12)
  }
})

test_that("three-owner binomial offsets are chain products of every owner's offset", {
  set.seed(1232);n<-80L;x<-matrix(rnorm(n*3),n,3);y<-rbinom(n,1,.5);o<-matrix(rnorm(n*3,sd=.1),n,3);w<-runif(n,.5,2)
  sites<-c("A","B","C")
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  plan<-list(formula="y~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=4L,
    columns=c(list(column("y","A")),lapply(1:3,function(j)column(paste0("x",j),sites[j]))),weight=list(id="w",site="C",code=1L,column=1L))
  parents<-setNames(lapply(1:3,function(j) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[j];p$family<-"binomial"
    p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)));p$alignment<-"aligned"
    id<-paste0("x",j);values<-setNames(list(x[,j],o[,j]),c(id,"offset"));p$roles<-setNames(list("predictor","offset"),c(id,"offset"))
    if(j==1L){values$y<-y;p$roles$y<-"response"}
    if(j==3L){values$w<-w;p$roles$w<-"weight"}
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)));p
  }),sites)
  states<-lapply(parents,function(p) {
    storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
    .model_score_pass(p,list(model="binomial-constants",kind="constants",coefficients=rep(0,4)),storage)
    storage$.models[["binomial-constants"]]
  })
  actual<-numeric()
  for(g in states$A$chain_groups)for(j in seq_along(g$outputs)) {
    factors<-lapply(sites,function(s)states[[s]]$chain_factor(g,seq_len(n),if(s==g$last)g$indices[[j]] else NULL))
    actual[g$outputs[j]]<-sum(Reduce(`*`,factors))
  }
  expect_equal(actual,unname(colSums(w*y*o)),tolerance=1e-12)
})

test_that("cloglog exponential totals reuse unchanged remote period factors", {
  set.seed(193);n<-120L;x<-matrix(rnorm(n*3),n,3)
  time<-rexp(n,.5)+.1;event<-rbinom(n,1,.6);w<-runif(n,.7,1.3)
  parents<-survival_three_parents(n,x,time,event,w)
  for(p in parents)p$plan$link<-"cloglog"
  beta<-c(0,.2,-.1,.3);alpha<-c(-1.3,-.6,-.2);prepared<-list()
  request<-list(model="period-exponentials",kind="cloglog-gradient",coefficients=beta,periods=alpha)
  states<-lapply(parents,function(p) {
    storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
    prepared[[p$site]]<<-.model_score_pass(p,request,storage)
    storage$.models[[request$model]]
  })
  actual<-numeric()
  for(g in states$A$chain_groups)for(j in seq_along(g$outputs)) {
    factors<-lapply(names(states),function(s)states[[s]]$chain_factor(g,seq_len(n),if(s==g$last)g$indices[[j]] else NULL))
    actual[g$outputs[j]]<-sum(Reduce(`*`,factors))
  }
  X<-cbind(1,x);eta<-drop(X%*%beta);period<-parents$A$survival_period
  expected<-unlist(lapply(1:3,function(j)drop(crossprod(X,w*exp(eta+alpha[j])*(period>=j&!(period==j&event==1))))))
  expect_equal(actual,expected,tolerance=1e-12)
  expect_lte(length(prepared$A$groups),3L)
  expect_identical(prepared$A$groups,prepared$B$groups)
  expect_identical(prepared$A$groups,prepared$C$groups)
})
