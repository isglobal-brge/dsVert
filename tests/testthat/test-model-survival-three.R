survival_three_parents <- function(n,x,time,event,weight=NULL,mask=NULL,eligible=NULL,time_site="A") {
  sites<-c("A","B","C");breaks<-c(1,2);periods<-1L+findInterval(time,breaks,left.open=TRUE)
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  plan<-list(formula="event~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=6L,
    offsets=list(),columns=c(list(column("event",time_site)),lapply(1:3,function(j)column(paste0("x",j),sites[j]))))
  if(!is.null(weight))plan$weight<-list(id="w",site="B",code=1L,column=1L)
  setNames(lapply(1:3,function(j) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[j]
    p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
    p$alignment<-"aligned";p$family<-"survival";p$periods<-3L
    id<-paste0("x",j);values<-setNames(list(x[,j]),id);p$roles<-setNames(list("predictor"),id)
    if(sites[j]==time_site){values$event<-event;p$roles$event<-"response";p$survival_period<-periods}
    if(j==2L&&!is.null(weight)){values$w<-weight;p$roles$w<-"weight"}
    if(!is.null(mask)) {
      p$mask<-mask[[j]];p$admitted<-TRUE;p$eligible<-eligible
      values<-lapply(values,function(v){v[!p$mask]<-0;v})
      if(sites[j]==time_site)p$survival_period[!p$mask]<-0L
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
    prepared<-list()
    states<-lapply(parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      out<-.model_score_pass(p,request,storage);expect_identical(out$groups,.model_score_pass(p,
        modifyList(request,list(model="survival-constants-2")),storage)$groups)
      prepared[[p$site]]<<-out
      storage$.models[["survival-constants"]]
    })
    actual<-numeric()
    for(out in prepared)for(id in names(out$local_totals))actual[as.integer(id)]<-unlist(out$local_totals[[id]])[1]
    if(!private)expect_true(all(as.character(length(actual)-2:0)%in%names(prepared$A$local_totals)))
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

test_that("three-owner cloglog gives Fisher and observed information on private cohorts", {
  set.seed(1239);n<-150L;x<-matrix(rnorm(n*3),n,3);time<-rexp(n,.5)+.1;event<-rbinom(n,1,.6)
  w<-runif(n,.7,1.3);masks<-list(A=seq_len(n)%%7!=0,B=seq_len(n)%%11!=0,C=seq_len(n)%%13!=0)
  for(time_site in c("A","B","C"))for(private in c(FALSE,TRUE)) {
    keep<-if(private)Reduce(`&`,masks) else rep(TRUE,n)
    parents<-survival_three_parents(n,x,time,event,w,if(private)masks,sum(keep),time_site)
    for(p in parents)p$plan$link<-"cloglog"
    beta<-c(0,.1,-.1,.05);alpha<-c(-.7,-.4,-.2);design<-cbind(1,x)
    period<-.model_survival_periods(time,c(1,2));eta<-drop(design%*%beta)
    v<-lapply(1:3,function(j) {
      u<-exp(eta+alpha[j]);E<-expm1(u);ev<-as.numeric(period==j&event==1)*keep*w
      risk<-as.numeric(period>=j)*keep*w
      list(exp=(risk-ev)*u,mean=ev*u/E,objective=ev*(-log(-expm1(-u))),
        fisher=risk*u^2/E,observed=(risk-ev)*u+ev*u*((u-1)*exp(u)+1)/E^2)
    })
    radius<-Reduce(pmax,lapply(1:3,function(j)vapply(parents,function(p).model_survival_predictor(p,list(periods=alpha,coefficients=beta),j)$radius,numeric(1))))
    info<-function(field) {
      h<-crossprod(x,x*Reduce(`+`,lapply(v,`[[`,field)))
      c(unlist(lapply(1:3,function(i)h[i,seq_len(i)])),unlist(lapply(v,function(z)drop(crossprod(design,z[[field]])))))
    }
    for(kind in c("gradient","gradient-sum","objective","observed")) {
      request<-list(model="cloglog-three",kind=if(kind=="gradient-sum")"gradient" else kind,gradient_sum=kind=="gradient-sum",coefficients=beta,periods=alpha,producer="row",radius=rep(list(radius),3),tolerance=1e-10)
      request$series<-.model_survival_series(parents$A,request)$series;prepared<-list()
      states<-lapply(parents,function(p) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        prepared[[p$site]]<<-.model_score_pass(p,request,storage);storage$.models[[request$model]]
      })
      actual<-survival_three_totals(states,prepared)
      expected<-switch(kind,
        `gradient-sum`=c(drop(crossprod(x,Reduce(`+`,lapply(v,function(z)z$exp-z$mean)))),vapply(v,function(z)sum(z$exp-z$mean),numeric(1))),
        gradient=c(unlist(lapply(v,function(z)drop(crossprod(design,z$exp)))),unlist(lapply(v,function(z)drop(crossprod(design,z$mean))))),
        objective=c(vapply(v,function(z)sum(z$exp),numeric(1)),vapply(v,function(z)sum(z$objective),numeric(1))),
        observed=c(info("fisher"),info("observed")))
      expect_equal(actual,unname(expected),tolerance=1e-8)
      expect_identical(states$A$row_graph,states$B$row_graph);expect_identical(states$A$row_graph,states$C$row_graph)
      expect_true(all(is.finite(unlist(prepared$A$predictor_error))))
      if(kind=="observed") {
        selected<-seq.int(2L,length(expected),by=3L);request$outputs<-as.list(selected)
        states<-lapply(parents,function(p) {
          storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
          prepared[[p$site]]<<-.model_score_pass(p,request,storage);storage$.models[[request$model]]
        })
        expect_equal(survival_three_totals(states,prepared),unname(expected[selected]),tolerance=1e-8)
      }
    }
  }
})
