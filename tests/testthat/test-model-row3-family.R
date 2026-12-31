# Evaluate the local graph algebra without encryption, including output sums.
test_that('directed local sums enclose cancellation and final rounding', {
  total<-function(x).Call('dsvert_sum_values',as.double(x),PACKAGE='dsVert')
  z<-total(c(rep(2^60,100),rep(1,100),rep(-2^60,100)))
  expect_identical(z[1],100);expect_identical(z[2],0)
  z<-total(c(1,2^-53));expect_identical(z[1],1)
  expect_gte(z[2],2^-53);expect_lte(z[2],2^-52)
  expect_equal(total(numeric()),c(0,0,0))
  expect_error(total(c(1,Inf)),'Invalid local sum term')
})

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
  for(k in names(prepared$A$duplicates))actual[as.integer(k)]<-actual[prepared$A$duplicates[[k]]]
  actual
}

test_that('three-owner NB and ordinal factors include remote responses, weights and offsets', {
  set.seed(780);n<-80L;sites<-c('A','B','C');x<-rnorm(n);z<-rnorm(n);o<-rnorm(n,sd=.1)
  w<-runif(n,.7,1.3);theta<-2;yn<-rnbinom(n,mu=2,size=theta);yo<-sample(1:3,n,TRUE)
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  masks<-list(A=seq_len(n)%%7!=0,B=seq_len(n)%%11!=0,C=seq_len(n)%%13!=0)
  for(private in c(FALSE,TRUE))for(response in sites)for(family in c('negative.binomial','ordinal')) {
    keep<-if(private)Reduce(`&`,masks) else rep(TRUE,n);we<-w*keep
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
      if(private) {
        p$mask<-masks[[site]];p$admitted<-TRUE;p$eligible<-sum(keep)
        values<-lapply(values,function(v){v[!p$mask]<-0;v})
      }
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)));p
    }),sites)
    beta<-c(if(family=='ordinal')0 else .3,.2,-.1);cuts<-c(-.6,.9)
    design<-cbind(1,x,z);eta<-drop(design%*%beta)+o;mu<-plogis(eta-log(theta));sp<-log1p(exp(eta)/theta)
    active<-sapply(1:2,function(j)as.numeric(yo==j|yo==j+1));ord<-sapply(cuts,function(a)a-eta);q<-plogis(ord)
    pack<-function(h)unlist(lapply(seq_len(nrow(h)),function(i)h[i,seq_len(i)]))
    kinds<-if(family=='ordinal')c('constants','gradient','gradient-sum','objective','information') else c('score','information')
    for(kind in kinds) {
      request<-list(model='row3-family',kind=kind,producer='row',coefficients=beta,theta=theta,cutpoints=cuts,tolerance=1e-10)
      if(kind!='constants') {
        bands<-lapply(parents,function(p).model_score_bands(p,request))
        if(family=='ordinal'&&kind=='gradient') {
          predictors<-lapply(1:2,function(j)lapply(parents,function(p).model_ordinal_predictor(p,request,j)))
          for(j in 1:2)expect_equal(Reduce(`+`,lapply(predictors[[j]],`[[`,'eta'))[keep],(cuts[j]-eta)[keep],tolerance=1e-14)
          for(site in c('B','C')) {
            expect_identical(predictors[[1]][[site]]$eta,predictors[[2]][[site]]$eta)
            expect_identical(predictors[[1]][[site]]$error,predictors[[2]][[site]]$error)
          }
        }
        request$radius<-if(family=='ordinal')lapply(1:2,function(j)lapply(bands,function(b)b$radius[[j]])) else lapply(bands,`[[`,'radius')
        request$series<-.model_score_series(parents$A,request)$series
      }
      request<-.vert_decode(.model_encode(request));prepared<-list()
      states<-lapply(parents,function(p) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        prepared[[p$site]]<<-.model_score_pass(p,request,storage);storage$.models[[request$model]]
      })
      actual<-row3_family_values(states,prepared)
      if(private)for(prep in prepared)expect_length(prep$local_values,0L)
      if(family=='negative.binomial'&&kind=='information')expect_length(prepared$A$duplicates,8L)
      if(kind=='constants')expect_equal(states$A$row_total,n)
      if(family=='negative.binomial')expected<-if(kind=='score')c(sum(we*(yn+theta)*sp),drop(crossprod(design,we*(yn+theta)*mu)),
        sum(we*sp),sum(we*(yn+theta)*mu),sum(we*(lgamma(yn+theta)-lgamma(theta)-lgamma(yn+1))),
        sum(we*(digamma(theta)-digamma(yn+theta))),0,sum(we*yn*o),
        sum(we*((yn+theta)*log1p(yn/theta)-ifelse(yn==0,0,yn*log(yn/theta))-lgamma(yn+theta)+lgamma(theta)+lgamma(yn+1)))) else
        c(pack(crossprod(design,design*(we*(yn+theta)*mu*(1-mu)))),pack(crossprod(design,design*(we*mu))),
          drop(crossprod(design,we*mu)),drop(crossprod(design,we*(yn+theta)*mu*(1-mu))),
          sum(we*(yn+theta)*mu*(1-mu)),sum(we*mu),sum(we*(trigamma(theta)-trigamma(yn+theta))))
      else expected<-switch(kind,
        constants=c(vapply(1:3,function(j)sum(we*(yo==j)),numeric(1)),drop(crossprod(design,we*(yo<=2))),0,0,sum(we*(yo<=2)*o)),
        gradient=unlist(lapply(1:2,function(j)drop(crossprod(design,we*active[,j]*q[,j])))),
        `gradient-sum`=c(drop(crossprod(design[,-1],we*rowSums(active*q))),colSums(we*active*q)),
        objective=colSums(we*active*(pmax(ord,0)+log1p(exp(-abs(ord))))),
        information={curvature<-we*active*q*(1-q)
          c(pack(crossprod(design[,-1],design[,-1]*rowSums(curvature))),
            unlist(lapply(1:2,function(j)drop(crossprod(design,curvature[,j])))))})
      expect_equal(actual,unname(expected),tolerance=1e-8,info=paste(family,response,kind))
      expect_identical(states$A$row_graph,states$B$row_graph)
      expect_identical(states$A$row_graph,states$C$row_graph)
    }
  }
})

test_that('fine skeleton proposals retain enough nodes for the uniform bound', {
  set.seed(582);sites<-c('A','B','C');eta<-rbind(as.matrix(expand.grid(rep(list(c(-1,1)),3))),matrix(runif(120,-1,1),ncol=3))
  for(fun in c('mean','softplus')) {
    cache<-new.env(parent=emptyenv());proposal<-.model_series3_propose(rep(1,3),fun,1e-13,cache)
    z<-.model_series3_verify(proposal,rep(1,3),fun,1e-13,cache)
    expect_lte(z$error,1e-13)
    expect_identical(.model_series3_verify(proposal,rep(1,3),fun,1e-13,cache),z)
    changed<-proposal;changed$lambda[[1]][[1]]<-changed$lambda[[1]][[1]]+1e-4
    expect_gt(.model_series3_verify(changed,rep(1,3),fun,1e-13,cache)$error,1e-6)
    f<-lapply(1:3,function(j).model_series3_factors(z,list(eta=eta[,j],error=0,weight=1,sites=sites),sites[j]))
    value<-rep(0,nrow(eta));L<-z$rank[2]
    for(m in seq_len(z$rank[1]))value<-value+f[[1]]$value[,m]*rowSums(f[[2]]$value[,(m-1L)*L+seq_len(L),drop=FALSE]*f[[3]]$value)
    exact<-if(fun=='mean')plogis(rowSums(eta)) else log1p(exp(rowSums(eta)))
    expect_lte(max(abs(value-exact)),z$error)
    for(j in 1:3)expect_true(all(apply(abs(f[[j]]$value),2,max)<=f[[j]]$amplitude))
  }
})
test_that('native output subdivisions preserve the planned total order', {
  groups<-list(list(combo=1L,owner='A',outputs=1:4),list(combo=2L,owner='C',outputs=c(7L,9L)))
  output<-list(list(Branch=0L,Owner='ka',Totals=list('total1','total2')),
    list(Branch=0L,Owner='ka',Totals=list('total3','total4')),
    list(Branch=1L,Owner='kc',Totals=list('total7','total9')))
  keys<-list(A='ka',B='kb',C='kc')
  adjusted<-.model_row_output_groups(groups,output,keys)
  expect_equal(lengths(lapply(adjusted,`[[`,'outputs')),c(2L,2L,2L))
  expect_equal(unlist(lapply(adjusted,`[[`,'outputs')),c(1:4,7L,9L))
  changed<-output;changed[[2]]$Totals<-list('total3','total7')
  expect_error(.model_row_output_groups(groups,changed,keys),'changed the requested totals')
  changed<-output;changed[[3]]$Owner<-'kb'
  expect_error(.model_row_output_groups(groups,changed,keys),'changed the requested totals')
})

test_that('private three-owner IPW keeps every weight term and log-weight contribution', {
  set.seed(789);n<-80L;sites<-c('A','B','C');x<-rnorm(n);z<-rnorm(n);t<-rbinom(n,1,.5)
  masks<-list(A=seq_len(n)%%7!=0,B=seq_len(n)%%11!=0,C=seq_len(n)%%13!=0);keep<-Reduce(`&`,masks)
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  for(estimand in c('ATE','ATT','ATC')) {
    plan<-list(formula='y~x+z',keys=as.list(setNames(sites,sites)),parameters=3L,
      columns=list(column('y','A'),column('x','B'),column('z','C')),ipw=list(estimand=estimand))
    eta_ps<-list(A=rep(.1,n),B=.2*x,C=-.1*z);eta<-Reduce(`+`,eta_ps);mu<-plogis(eta)
    weight<-switch(estimand,ATE=ifelse(t==1,1/mu,1/(1-mu)),ATT=ifelse(t==1,1,exp(eta)),ATC=ifelse(t==0,1,exp(-eta)))
    parents<-setNames(lapply(sites,function(site) {
      p<-new.env(parent=emptyenv());p$id<-'parent';p$n<-n;p$site<-site;p$plan<-plan;p$alignment<-'aligned';p$family<-'binomial'
      p$done<-which(vapply(.model_pairs(plan$keys),function(pair)site%in%pair,logical(1)))
      p$mask<-masks[[site]];p$admitted<-TRUE;p$eligible<-sum(keep)
      values<-switch(site,A=list(y=t),B=list(x=x),C=list(z=z));p$roles<-setNames(as.list(if(site=='A')'response' else 'predictor'),names(values))
      p$expressions<-lapply(values,function(v){v[!p$mask]<-0;list(one=matrix(v,ncol=1),two=matrix(v,ncol=1))})
      p$ipw_eta<-eta_ps[[site]];p$ipw_eta[!p$mask]<-0;p$ipw_error<-0;p$ipw_design_radius<-4
      p$ipw_own<-site=='A';p$ipw_treatment<-if(p$ipw_own)t else rep(1,n)
      terms<-.model_ipw_terms(plan$ipw,p$ipw_treatment,p$ipw_own)
      exponent<-list(rep(1,n),exp(-p$ipw_eta),exp(p$ipw_eta))
      p$ipw_factors<-Filter(Negate(is.null),Map(function(a,b)if(!is.null(a))a*b,terms,exponent));p
    }),sites)
    beta<-c(.1,.15,-.1);X<-cbind(1,x,z);q<-plogis(drop(X%*%beta))
    for(kind in c('gradient','information','ipw-log')) {
      request<-list(model='ipw-three',kind=kind,producer='row',coefficients=beta,tolerance=1e-10)
      if(kind=='ipw-log') {
        bands<-lapply(parents,function(p).model_score_bands(p,list(ipw=TRUE)))
        request$radius<-lapply(bands,`[[`,'radius')
        if(estimand=='ATE')request$series<-.model_score_series(parents$A,c(request,list(ipw=TRUE)))$series
      } else {
        bands<-lapply(parents,function(p).model_score_bands(p,request));request$radius<-lapply(bands,`[[`,'radius')
        request$series<-.model_score_series(parents$A,request)$series
      }
      prepared<-list();states<-lapply(parents,function(p) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        prepared[[p$site]]<<-.model_score_pass(p,request,storage);storage$.models[[request$model]]
      })
      actual<-row3_family_values(states,prepared)
      if(kind=='ipw-log') {
        actual<-switch(estimand,ATE=actual[1]-sum(actual[-1]),ATT=sum(actual),ATC=-sum(actual))
        expected<-sum(keep*log(weight))
      } else expected<-if(kind=='gradient')drop(crossprod(X,keep*weight*q)) else {
        h<-crossprod(X,X*(keep*weight*q*(1-q)));unlist(lapply(1:3,function(i)h[i,seq_len(i)]))
      }
      expect_equal(actual,unname(expected),tolerance=1e-8)
    }
  }
})
