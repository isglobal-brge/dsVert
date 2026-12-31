test_that("three-owner node packing preserves every score and information term", {
  set.seed(721)
  for(n in c(200L,1000L,2000L)) {
    x<-matrix(rnorm(n*3),n,3);y<-rbinom(n,1,.5);beta<-c(.1,.2,-.15,.1)
    column<-function(name,site)list(name=name,site=site,
      factors=list(list(id=name,site=site,code=1L,column=1L)))
    sites<-c("A","B","C")
    plan<-list(formula="y~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=4L,
      columns=c(list(column("y","A")),lapply(1:3,function(j)column(paste0("x",j),sites[j]))))
    parents<-setNames(lapply(1:3,function(j) {
      p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[j]
      p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
      p$alignment<-"aligned";p$family<-"binomial"
      id<-paste0("x",j);values<-setNames(list(x[,j]),id);p$roles<-setNames(list("predictor"),id)
      if(j==1L){values$y<-y;p$roles$y<-"response"}
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)));p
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
      for(co in states$A$row_combos) {
        nodes<-unlist(lapply(states$A$row_branches[co$branches],`[[`,"nodes"))
        nodes<-nodes[!is.na(nodes)]
        expect_equal(nodes,seq_len(prepared$A$ranks[[co$fun]][[1]]))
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
      expected<-if(kind=="score")c(sum(log1p(exp(eta))),drop(crossprod(design,mu))) else {
        h<-crossprod(design*sqrt(mu*(1-mu)));unlist(lapply(1:4,function(i)h[i,seq_len(i)]))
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
