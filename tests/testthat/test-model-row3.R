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
