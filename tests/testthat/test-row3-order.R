test_that('public radius scheduling preserves three-owner score and information totals', {
  set.seed(791);n<-80L;sites<-c('A','B','C');x<-matrix(rnorm(n*3),n,3)
  mask<-list(A=seq_len(n)%%7!=0,B=seq_len(n)%%11!=0,C=seq_len(n)%%13!=0);keep<-Reduce(`&`,mask)
  col<-function(id,site)list(name=id,site=site,factors=list(list(id=id,site=site,code=1L,column=1L)))
  plan<-list(formula='y~x1+x2+x3',keys=as.list(setNames(sites,sites)),parameters=4L,
    columns=c(list(col('y','A')),lapply(1:3,function(j)col(paste0('x',j),sites[j]))))
  parents<-setNames(lapply(1:3,function(j) {
    p<-new.env(parent=emptyenv());p$id<-'parent';p$n<-n;p$site<-sites[j];p$plan<-plan;p$alignment<-'aligned';p$family<-'binomial'
    p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
    p$mask<-mask[[j]];p$admitted<-TRUE;p$eligible<-sum(keep)
    values<-setNames(list(x[,j]*p$mask),paste0('x',j));p$roles<-setNames(list('predictor'),names(values))
    if(j==1L){values$y<-rep(0,n);p$roles$y<-'response'}
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)));p
  }),sites)
  beta<-c(.1,.2,-.1,.05);X<-cbind(1,x);eta<-drop(X%*%beta)
  treatment<-rbinom(n,1,.5);alpha<-c(.1,.2,-.3,.1)
  for(weighted in c(FALSE,TRUE)) {
  weights<-rep(1,n)
  if(weighted) {
    propensity<-drop(X%*%alpha);weights<-1+ifelse(treatment==1,exp(-propensity),exp(propensity))
    for(p in parents) {
      p$plan$ipw<-list(columns=c(list(col('treatment','A')),plan$columns[-1]),intercept=1L,
        coefficients=as.list(alpha),offsets=list(),estimand='ATE')
      if(p$site=='A')p$expressions$treatment<-list(one=matrix(treatment,ncol=1))
      .model_ipw_prepare(p)
    }
  }
  for(kind in c('score','information')) {
  expected<-if(kind=='score')c(sum(keep*weights*log1p(exp(eta))),drop(crossprod(X,keep*weights*plogis(eta)))) else {
    H<-crossprod(X,X*(keep*weights*plogis(eta)*plogis(-eta)))
    unlist(lapply(seq_len(ncol(X)),function(i)H[i,seq_len(i)]),use.names=FALSE)
  }
  for(order in list(c('B','A','C'),c('C','B','A'))) {
    bands<-lapply(parents,function(p).model_score_bands(p,list(coefficients=beta)))
    request<-list(model='ordered-three',kind=kind,coefficients=beta,producer='row',site_order=as.list(order),
      radius=lapply(bands[order],`[[`,'radius'),tolerance=1e-10)
    request$series<-.model_score_series(parents$A,request)$series;prepared<-list()
    states<-lapply(parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      prepared[[p$site]]<<-.model_score_pass(p,request,storage);storage$.models[[request$model]]
    })
    A<-states[[order[1]]];B<-states[[order[2]]];C<-states[[order[3]]];rows<-seq_len(A$row_total)
    branches<-lapply(seq_along(B$row_branches),function(b)Reduce(`+`,Map(function(i,w)C$row_factor(i,rows)*w,
      B$row_branches[[b]]$inputs,B$row_combine(b,rows))))
    actual<-numeric()
    for(g in A$row_groups) {
      co<-A$row_combos[[g$combo]];value<-Reduce(`+`,Map(`*`,branches[co$branches],A$row_combine2(g$combo,rows)))
      for(k in g$outputs)actual[k]<-sum(value*states[[g$owner]]$row_evaluate(k,rows))
    }
    expect_equal(actual,unname(expected),tolerance=1e-8)
    for(s in sites){expect_identical(names(states[[s]]$plan$keys),order);expect_identical(prepared[[s]]$site_order,as.list(order))}
  }
  }
  }
  expect_error(.model_row3_order(list(sites=sites),list(site_order=c('A','B','B'))),'Invalid three-owner role order')
})

test_that('three-owner predictor bands contain their inputs with coarse public steps', {
  x<-c(0,2^-1074,2^-1022,seq(.01,8,length.out=200),1,1+2^-52,1.25,1.25+2^-52,1.75+2^-52)
  r<-vapply(x,.model_predictor_radius,numeric(1),sites=c('A','B','C'))
  expect_true(all(r>=x));expect_true(all(r[x>=.01]<=1.25*x[x>=.01]))
  expect_equal(.model_predictor_radius(1.1,c('A','B')),2)
  expect_equal(.model_predictor_radius(1.1,c('A','B','C')),1.25)
  expect_equal(.model_predictor_radius(1.25+2^-52,c('A','B','C')),1.5)
})
