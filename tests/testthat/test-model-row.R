test_that("protected logistic rows retain weights, offsets, masks and local information products", {
  set.seed(720);n<-80L;x<-matrix(rnorm(n*3),n,3);y<-rbinom(n,1,.5);w<-runif(n,.5,2)
  beta<-c(.1,.2,-.15,.1);offsets<-matrix(rnorm(n*2,sd=.02),n,2);mask<-seq_len(n)%%7L!=0L
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  plan<-list(formula="y~x1+x2+x3",keys=list(A="A",B="B"),parameters=4L,
    columns=list(column("y","A"),column("x1","A"),column("x2","B"),column("x3","A")),
    weight=list(id="weight",site="B",code=1L,column=1L))
  parents<-setNames(lapply(1:2,function(k) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-c("A","B")[k]
    p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)));p$alignment<-"aligned";p$family<-"binomial";p$mask<-mask;p$eligible<-sum(mask)
    values<-list(offset=offsets[,k]);p$roles<-list(offset="offset")
    for(j in if(k==1L)c(1L,3L) else 2L){id<-paste0("x",j);values[[id]]<-x[,j];p$roles[[id]]<-"predictor"}
    if(k==1L){values$y<-y;p$roles$y<-"response"}else{values$weight<-w;p$roles$weight<-"weight"}
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)));p
  }),c("A","B"))
  radius<-vapply(parents,function(p).model_predictor(p,beta)$radius,numeric(1))
  design<-cbind(1,x);eta<-drop(design%*%beta)+rowSums(offsets)
  for(kind in c("score","information")) {
    request<-list(model="row-test",kind=kind,coefficients=beta,producer="row",radius=radius,tolerance=1e-10)
    request$series<-.model_score_series(parents[[1]],request)$series
    states<-lapply(parents,function(p){storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv());.model_score_pass(p,request,storage);storage$.models[["row-test"]]})
    actual<-numeric();rows<-seq_len(n)
    for(g in states$A$row_groups) {
      branch<-states$A$row_branches[[g$branch]]
      left<-states$A$row_combine(g$branch,rows)
      protected<-Reduce(`+`,Map(function(i,z)states$B$row_factor(i,rows)*z,branch$inputs,left))
      for(k in g$outputs)actual[k]<-sum(protected*states[[g$owner]]$row_evaluate(k,rows))
    }
    mu<-plogis(eta);weight<-w*mask
    expected<-if(kind=="score")c(sum(weight*log1p(exp(eta))),drop(crossprod(design,weight*mu)))else {
      h<-crossprod(design*sqrt(weight*mu*(1-mu)));unlist(lapply(1:4,function(i)h[i,seq_len(i)]))
    }
    expect_equal(actual,unname(expected),tolerance=1e-8)
    expect_identical(states$A$row_graph,states$B$row_graph)
    expect_equal(sum(vapply(states$A$row_branches,`[[`,logical(1),"send")),if(kind=="score")1L else 3L)
    if(kind=="information") {
      repeated<-request;repeated$model<-"repeated-row"
      z<-repeated$series$information
      half<-as.list(unlist(z$a[[1]])/2)
      z$a<-c(list(half,half),z$a[-1]);z$b<-c(z$b[1],z$b)
      repeated$series$information<-z
      duplicate<-lapply(parents,function(p){storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv());.model_score_pass(p,repeated,storage);storage$.models[["repeated-row"]]})
      expect_equal(length(duplicate$B$row_inputs),length(states$B$row_inputs))
      expect_true(anyDuplicated(duplicate$A$row_branches[[1]]$inputs)>0L)
      actual<-numeric()
      for(g in duplicate$A$row_groups) {
        branch<-duplicate$A$row_branches[[g$branch]]
        left<-duplicate$A$row_combine(g$branch,rows)
        protected<-Reduce(`+`,Map(function(i,z)duplicate$B$row_factor(i,rows)*z,branch$inputs,left))
        for(k in g$outputs)actual[k]<-sum(protected*duplicate[[g$owner]]$row_evaluate(k,rows))
      }
      expect_equal(actual,unname(expected),tolerance=1e-8)
    }
  }
})
