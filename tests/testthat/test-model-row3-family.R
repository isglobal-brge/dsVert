# Evaluate the local graph algebra without encryption, including output sums.
row3_family_values <- function(states, prepared) {
  rows<-seq_len(states$A$row_total)
  branches<-lapply(seq_along(states$B$row_branches),function(b) {
    br<-states$B$row_branches[[b]]
    Reduce(`+`,Map(function(i,w)states$C$row_factor(i,rows)*w,br$inputs,states$B$row_combine(b,rows)))
  })
  actual<-numeric()
  for(site in names(prepared))for(k in names(prepared[[site]]$local_values))
    actual[as.integer(k)]<-prepared[[site]]$local_values[[k]]
  for(g in states$A$row_groups) {
    co<-states$A$row_combos[[g$combo]]
    combined<-Reduce(`+`,Map(`*`,branches[co$branches],states$A$row_combine2(g$combo,rows)))
    for(k in g$outputs)actual[k]<-sum(combined*states[[g$owner]]$row_evaluate(k,rows))
  }
  actual
}

test_that('three-owner NB and ordinal factors include remote responses, weights and offsets', {
  set.seed(780);n<-80L;sites<-c('A','B','C');x<-rnorm(n);z<-rnorm(n);o<-rnorm(n,sd=.1)
  w<-runif(n,.7,1.3);theta<-2;yn<-rnbinom(n,mu=2,size=theta);yo<-sample(1:3,n,TRUE)
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  for(response in sites)for(family in c('negative.binomial','ordinal')) {
    plan<-list(formula='y~x+z+offset(o)',keys=as.list(setNames(sites,sites)),parameters=4L,
      levels=as.list(letters[1:3]),offsets=list(list(id='o',site='C')),columns=list(column('y',response),column('x','B'),column('z','C')),
      weight=list(id='w',site='C',code=1L,column=1L))
    parents<-setNames(lapply(sites,function(site) {
      p<-new.env(parent=emptyenv());p$id<-'parent';p$n<-n;p$site<-site;p$plan<-plan;p$alignment<-'aligned';p$family<-family
      p$done<-which(vapply(.model_pairs(plan$keys),function(pair)site%in%pair,logical(1)))
      values<-list();p$roles<-list()
      put<-function(name,value,role){values[[name]]<<-value;p$roles[[name]]<-role}
      if(site==response)put('y',if(family=='ordinal')yo else yn,'response')
      if(site=='B')put('x',x,'predictor')
      if(site=='C'){put('z',z,'predictor');put('w',w,'weight');put('o',o,'offset')}
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)));p
    }),sites)
    beta<-c(if(family=='ordinal')0 else .3,.2,-.1);cuts<-c(-.6,.9)
    design<-cbind(1,x,z);eta<-drop(design%*%beta)+o;mu<-plogis(eta-log(theta));sp<-log1p(exp(eta)/theta)
    active<-sapply(1:2,function(j)as.numeric(yo==j|yo==j+1));ord<-sapply(cuts,function(a)a-eta);q<-plogis(ord)
    pack<-function(h)unlist(lapply(seq_len(nrow(h)),function(i)h[i,seq_len(i)]))
    kinds<-if(family=='ordinal')c('constants','gradient','objective','information') else c('score','information')
    for(kind in kinds) {
      request<-list(model='row3-family',kind=kind,producer='row',coefficients=beta,theta=theta,cutpoints=cuts,tolerance=1e-10)
      if(kind!='constants') {
        bands<-lapply(parents,function(p).model_score_bands(p,request))
        request$radius<-if(family=='ordinal')lapply(1:2,function(j)lapply(bands,function(b)b$radius[[j]])) else lapply(bands,`[[`,'radius')
        request$series<-.model_score_series(parents$A,request)$series
      }
      request<-.vert_decode(.model_encode(request));prepared<-list()
      states<-lapply(parents,function(p) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        prepared[[p$site]]<<-.model_score_pass(p,request,storage);storage$.models[[request$model]]
      })
      actual<-row3_family_values(states,prepared)
      if(family=='negative.binomial')expected<-if(kind=='score')c(sum(w*(yn+theta)*sp),drop(crossprod(design,w*(yn+theta)*mu)),
        sum(w*sp),sum(w*(yn+theta)*mu),sum(w*(lgamma(yn+theta)-lgamma(theta)-lgamma(yn+1))),
        sum(w*(digamma(theta)-digamma(yn+theta))),0,sum(w*yn*o),
        sum(w*((yn+theta)*log1p(yn/theta)-ifelse(yn==0,0,yn*log(yn/theta))-lgamma(yn+theta)+lgamma(theta)+lgamma(yn+1)))) else
        c(pack(crossprod(design,design*(w*(yn+theta)*mu*(1-mu)))),pack(crossprod(design,design*(w*mu))),
          drop(crossprod(design,w*mu)),drop(crossprod(design,w*(yn+theta)*mu*(1-mu))),
          sum(w*(yn+theta)*mu*(1-mu)),sum(w*mu),sum(w*(trigamma(theta)-trigamma(yn+theta))))
      else expected<-switch(kind,
        constants=c(vapply(1:3,function(j)sum(w*(yo==j)),numeric(1)),drop(crossprod(design,w*(yo<=2))),0,0,sum(w*(yo<=2)*o)),
        gradient=unlist(lapply(1:2,function(j)drop(crossprod(design,w*active[,j]*q[,j])))),
        objective=colSums(w*active*(pmax(ord,0)+log1p(exp(-abs(ord))))),
        information={curvature<-w*active*q*(1-q)
          c(pack(crossprod(design[,-1],design[,-1]*rowSums(curvature))),
            unlist(lapply(1:2,function(j)drop(crossprod(design,curvature[,j])))))})
      expect_equal(actual,unname(expected),tolerance=1e-8,info=paste(family,response,kind))
      expect_identical(states$A$row_graph,states$B$row_graph)
      expect_identical(states$A$row_graph,states$C$row_graph)
    }
  }
})
