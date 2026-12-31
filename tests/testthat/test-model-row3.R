test_that("shifted MPFR factors preserve a cancelled argument increment", {
  value<-.Call("dsvert_series_shifted_values",1,2^-54,2,c(-1,2),PACKAGE="dsVert")
  expect_identical(value,2^-54)
  expect_identical(.Call("dsvert_series_shifted_values",c(-2,0,2),0,2,c(0,1),PACKAGE="dsVert"),c(-1,0,1))
  expect_error(.Call("dsvert_series_shifted_values",3,0,2,c(0,1),PACKAGE="dsVert"),"outside its interval")
})

test_that("tight three-owner skeletons do not discard small needed directions", {
  radius<-c(2,2,.125);tolerance<-1e-14
  proposal<-.model_series3_propose(radius,"mean",tolerance,NULL)
  z<-.model_series3_verify(proposal,radius,"mean",tolerance,NULL)
  expect_lt(z$error,1e-13)
  set.seed(193);a<-runif(200,-2,2);b<-runif(200,-2,2);c<-runif(200,-.125,.125)
  factors<-lapply(seq_len(3L),function(j).model_series3_factors(z,
    list(eta=list(a,b,c)[[j]],weight=1,error=0,sites=c("A","B","C")),c("A","B","C")[j]))
  actual<-numeric(200);bound<-z$error
  for(m in seq_len(z$rank[1]))for(l in seq_len(z$rank[2])) {
    k<-(m-1L)*z$rank[2]+l
    actual<-actual+factors[[1]]$value[,m]*factors[[2]]$value[,k]*factors[[3]]$value[,l]
    amp<-c(factors[[1]]$amplitude[m],factors[[2]]$amplitude[k],factors[[3]]$amplitude[l])
    err<-c(factors[[1]]$error[m],factors[[2]]$error[k],factors[[3]]$error[l])
    bound<-bound+prod(amp+err)-prod(amp)+16*.Machine$double.eps*prod(amp+err)
  }
  expect_lte(max(abs(actual-plogis(a+b+c))),bound)
  bad<-proposal;bad$lambda[[1]][[1]]<-bad$lambda[[1]][[1]]+.01
  expect_gt(.model_series3_verify(bad,radius,"mean",tolerance,NULL)$error,.001)
})

test_that("a constant predictor retains all owners without a skeleton", {
  set.seed(194);eta<-list(runif(100,-1,1),runif(100,-1,1),runif(100,-1,1))
  for(zero in 1:3) {
    radius<-rep(1,3);radius[zero]<-0;input<-eta;input[[zero]][]<-0
    proposal<-.model_series3_propose(radius,"mean",1e-13,NULL)
    expect_identical(proposal$two,zero)
    z<-.model_series3_verify(proposal,radius,"mean",1e-13,NULL)
    f<-lapply(1:3,function(j).model_series3_factors(z,
      list(eta=input[[j]],weight=1,error=0,sites=c("A","B","C")),c("A","B","C")[j]))
    actual<-numeric(100)
    for(m in seq_len(z$rank[1]))for(l in seq_len(z$rank[2]))
      actual<-actual+f[[1]]$value[,m]*f[[2]]$value[,(m-1L)*z$rank[2]+l]*f[[3]]$value[,l]
    expect_equal(actual,plogis(Reduce(`+`,input)),tolerance=1e-12)
    radius[zero]<-1
    expect_error(.model_series3_verify(proposal,radius,"mean",1e-13,NULL),"zero predictor rectangle")
  }
})

test_that("three-owner node packing preserves every score and information term", {
  set.seed(721)
  for(n in c(200L,1000L,2000L))for(ipw in if(n==200L)c(FALSE,TRUE) else FALSE) {
    x<-matrix(rnorm(n*3),n,3);y<-rbinom(n,1,.5);beta<-c(.1,.2,-.15,.1)
    column<-function(name,site)list(name=name,site=site,
      factors=list(list(id=name,site=site,code=1L,column=1L)))
    sites<-c("A","B","C")
    plan<-list(formula="y~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=4L,
      columns=c(list(column("y","A")),lapply(1:3,function(j)column(paste0("x",j),sites[j]))))
    treatment<-rep(0:1,length.out=n);propensity<-.03*rowSums(x)
    if(ipw)plan$ipw<-list(estimand="ATE")
    total_weight<-if(ipw)ifelse(treatment==1,1/plogis(propensity),1/plogis(-propensity)) else rep(1,n)
    parents<-setNames(lapply(1:3,function(j) {
      p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[j]
      p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
      p$alignment<-"aligned";p$family<-"binomial"
      id<-paste0("x",j);values<-setNames(list(x[,j]),id);p$roles<-setNames(list("predictor"),id)
      if(j==1L){values$y<-y;p$roles$y<-"response"}
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
      if(ipw) {
        parts<-.model_ipw_terms(plan$ipw,treatment,j==1L);eta<-.03*x[,j]
        p$ipw_factors<-list(parts[[1]],parts[[2]]*exp(-eta),parts[[3]]*exp(eta))
      };p
    }),sites)
    radius<-vapply(parents,function(p).model_predictor(p,beta)$radius,numeric(1))
    design<-cbind(1,x);eta<-drop(design%*%beta);mu<-plogis(eta)
    for(kind in c("score","information")) {
      request<-list(model="row3-test",kind=kind,coefficients=beta,producer="row",radius=radius,tolerance=1e-10)
      request$series<-.model_score_series(parents[[1]],request)$series
      prepared<-list()
      states<-lapply(parents,function(p) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        prepared[[p$site]]<<-.model_score_pass(p,request,storage)
        storage$.models[["row3-test"]]
      })
      positions<-prepared$A$positions
      expect_equal(prepared$A$slots,positions*min(max(1L,floor(16384/n)),
        max(vapply(prepared$A$ranks,function(r)as.numeric(r[[2]]),numeric(1)))))
      expect_true(positions>0)
      if(n==2000L)expect_true(any(lengths(lapply(states$B$row_branches,`[[`,"inputs"))>1L))
      for(co in states$A$row_combos)for(fun in co$fun) {
        selected<-co$branches[co$functions==fun]
        nodes<-unlist(lapply(states$A$row_branches[selected],`[[`,"nodes"))
        nodes<-nodes[!is.na(nodes)]
        expect_equal(nodes,seq_len(prepared$A$ranks[[fun]][[1]]))
      }
      rows<-seq_len(states$A$row_total);actual<-numeric()
      inner<-prepared$A$slots/positions
      node_index<-((rows-1L)%%prepared$A$slots)%/%inner+1L
      term_index<-(rows-1L)%%inner+1L
      for(c in seq_along(states$A$row_combos)) {
        w<-states$A$row_combine2(c,rows)
        for(j in seq_along(w))expect_true(all(abs(w[[j]]/states$A$row_combo_scales[c])<=
          unlist(prepared$A$combo_node_bands[[c]][[j]])[node_index]))
      }
      for(b in seq_along(states$B$row_branches)) {
        weights<-states$B$row_combine(b,rows)
        for(i in seq_along(weights))expect_true(all(
          abs(weights[[i]]/states$B$row_branch_scales[b])<=
            unlist(prepared$B$branch_node_bands[[b]])[(node_index-1L)*inner*length(weights)+(i-1L)*inner+term_index]))
      }
      branches<-lapply(seq_along(states$B$row_branches),function(b) {
        br<-states$B$row_branches[[b]]
        Reduce(`+`,Map(function(i,w)states$C$row_factor(i,rows)*w,
          br$inputs,states$B$row_combine(b,rows)))
      })
      for(g in states$A$row_groups) {
        co<-states$A$row_combos[[g$combo]]
        protected<-Reduce(`+`,Map(`*`,branches[co$branches],states$A$row_combine2(g$combo,rows)))
        for(k in g$outputs)actual[k]<-sum(protected*states[[g$owner]]$row_evaluate(k,rows))
      }
      expected<-if(kind=="score")c(sum(total_weight*log1p(exp(eta))),drop(crossprod(design,total_weight*mu))) else {
        h<-crossprod(design*sqrt(total_weight*mu*(1-mu)));unlist(lapply(1:4,function(i)h[i,seq_len(i)]))
      }
      expect_equal(actual,unname(expected),tolerance=1e-8)
    }
  }
})

test_that("large information layouts pack branch families within cohort blocks", {
  n<-10000L;p<-20L;r<-20L;L<-4L;sites<-c("A","B","C")
  set.seed(844);x<-cbind(1,matrix(rnorm(n*p),n,p))
  cols<-c(list(list(name="(Intercept)",site="A",factors=list())),
    lapply(seq_len(p),function(i)list(name=paste0("x",i),site=sites[(i-1L)%%3L+1L],factors=list(list(id=paste0("x",i))))))
  parent<-new.env(parent=emptyenv());parent$id<-"parent";parent$n<-n;parent$alignment<-"aligned"
  parent$plan<-list(keys=as.list(setNames(sites,sites)),parameters=p+1L)
  testthat::local_mocked_bindings(
    .model_series3_verify=function(...)list(rank=c(r,L),error=0),
    .model_series3_factors=function(z,v,site) {
      count<-switch(site,A=r,B=r*L,C=L);value<-switch(site,A=1/r,B=1/L,C=1)
      list(value=matrix(value,n,count),error=rep(0,count),amplitude=rep(value,count))
    },.package="dsVert")
  outputs<-unlist(lapply(seq_len(p+1L),function(i)lapply(seq_len(i),function(j)
    list(indices=c(i,j),fun="information"))),recursive=FALSE)
  request<-list(model="large-row-test",radius=c(0,0,0),tolerance=1e-10,series=list(information=list()))
  prepared<-list()
  states<-setNames(lapply(sites,function(site) {
    v<-list(sites=sites,site=site,cols=cols,radius=0,error=0,x=lapply(seq_len(p+1L),function(i)x[,i]))
    storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
    prepared[[site]]<<-.model_row3_pass(parent,request,storage,v,"information",outputs)
    storage$.models[[request$model]]
  }),sites)
  expect_equal(length(states$A$row_branches),16L)
  expect_equal(prepared$A$positions,10L)
  rows<-seq_len(states$A$row_total)
  branches<-lapply(seq_along(states$B$row_branches),function(b) {
    br<-states$B$row_branches[[b]]
    Reduce(`+`,Map(function(i,w)states$C$row_factor(i,rows)*w,br$inputs,states$B$row_combine(b,rows)))
  })
  actual<-numeric(length(outputs))
  for(g in states$A$row_groups) {
    co<-states$A$row_combos[[g$combo]]
    combined<-Reduce(`+`,Map(`*`,branches[co$branches],states$A$row_combine2(g$combo,rows)))
    for(k in g$outputs)actual[k]<-sum(combined*states[[g$owner]]$row_evaluate(k,rows))
  }
  h<-crossprod(x);expected<-unlist(lapply(seq_len(p+1L),function(i)h[i,seq_len(i)]))
  expect_equal(actual,expected,tolerance=1e-10)
  for(ids in list(1:16,54:69,213:231)) {
    request$model<-"information-batch";request$kind<-"information";request$outputs<-as.list(ids)
    states<-setNames(lapply(sites,function(site) {
      v<-list(sites=sites,site=site,cols=cols,radius=0,error=0,x=lapply(seq_len(p+1L),function(i)x[,i]))
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_row3_pass(parent,request,storage,v,"information",outputs)
      storage$.models[[request$model]]
    }),sites)
    rows<-seq_len(states$A$row_total)
    branches<-lapply(seq_along(states$B$row_branches),function(b) {
      br<-states$B$row_branches[[b]]
      Reduce(`+`,Map(function(i,w)states$C$row_factor(i,rows)*w,br$inputs,states$B$row_combine(b,rows)))
    })
    actual<-numeric(length(ids))
    for(g in states$A$row_groups) {
      co<-states$A$row_combos[[g$combo]]
      combined<-Reduce(`+`,Map(`*`,branches[co$branches],states$A$row_combine2(g$combo,rows)))
      for(k in g$outputs)actual[k]<-sum(combined*states[[g$owner]]$row_evaluate(k,rows))
    }
    expect_equal(actual,expected[ids],tolerance=1e-10)
  }
  for(ids in list(c(1,1),c(0,1),c(1,232),c(1,1.5))) {
    request$outputs<-ids;storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
    expect_error(.model_row3_pass(parent,request,storage,list(sites=sites,site='A',cols=cols),'information',outputs),
      'Invalid information output selection')
  }
})

test_that('three-owner proposal reuse preserves independent verification', {
  cache<-new.env(parent=emptyenv());radius<-c(.25,.5,.75)
  proposed<-.model_series3_propose(radius,'mean',1e-10,cache)
  expect_identical(.model_series3_propose(radius,'mean',1e-10,cache),proposed)
  verified<-.model_series3_verify(proposed,radius,'mean',1e-10,new.env(parent=emptyenv()))
  expect_lte(verified$error,1e-10)
  changed<-.model_series3_propose(radius*2,'mean',1e-10,cache)
  expect_false(identical(changed,proposed))
  expect_true(is.environment(cache[['mean-inner']]))
})
