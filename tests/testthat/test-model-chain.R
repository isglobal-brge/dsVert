test_that("multi-owner Poisson chains reproduce weighted offset score, information and constants", {
  set.seed(2418); n<-80L; x<-matrix(rnorm(n*3),n,3); y<-rpois(n,2); w<-runif(n,.5,2)
  beta<-c(.2,.1,-.2,.3); design<-cbind(1,x)
  column<-function(name,site)list(name=name,site=site,
    factors=list(list(id=name,site=site,code=1L,column=1L)))
  for(owners in c(3L,5L,10L)) {
    sites<-LETTERS[seq_len(owners)];offsets<-matrix(rnorm(n*owners,sd=.02),n,owners)
    plan<-list(formula="y~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=4L,
      columns=c(list(column("y",sites[2])),lapply(1:3,function(j)column(paste0("x",j),sites[j]))),
      weight=list(id="weight",site=sites[3],code=1L,column=1L))
    parents<-setNames(lapply(seq_along(sites),function(k) {
      p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[k]
      p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
      p$alignment<-"aligned";p$family<-"poisson"
      values<-list(offset=offsets[,k]);p$roles<-list(offset="offset")
      if(k<=3L){id<-paste0("x",k);values[[id]]<-x[,k];p$roles[[id]]<-"predictor"}
      if(k==2L){values$y<-y;p$roles$y<-"response"}
      if(k==3L){values$weight<-w;p$roles$weight<-"weight"}
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
      p
    }),sites)
    for(kind in c("score","information","constants")) {
      coefficients<-if(kind=="constants")rep(0,4) else beta
      states<-lapply(parents,function(parent) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        .model_score_pass(parent,list(model="test-chain",kind=kind,coefficients=coefficients),storage)
        storage$.models[["test-chain"]]
      })
      actual<-numeric()
      for(g in states[[1]]$chain_groups)for(j in seq_along(g$outputs)) {
        factors<-lapply(sites,function(site)states[[site]]$chain_factor(g,seq_len(n),
          if(site==g$last)g$indices[[j]] else integer()))
        actual[g$outputs[j]]<-sum(Reduce(`*`,factors))
      }
      mu<-w*exp(drop(design%*%beta)+rowSums(offsets))
      expected<-if(kind=="score")c(sum(mu),drop(crossprod(design,mu))) else if(kind=="information") {
        h<-crossprod(design*sqrt(mu));unlist(lapply(1:4,function(i)h[i,seq_len(i)]))
      } else c(sum(w*ifelse(y==0,0,y*log(y))),sum(w*lgamma(y+1)),
        colSums(offsets*(w*y)),sum(w*exp(rowSums(offsets))))
      expect_equal(actual,unname(expected),tolerance=1e-12)
    }
  }
})
