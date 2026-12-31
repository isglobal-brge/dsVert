ipw_fixture <- function(estimand="ATE",share=NULL,family="gaussian",n=90L) {
  set.seed(311);x<-rnorm(n);z<-rnorm(n);u<-rnorm(n);o<-rnorm(n,sd=.1)
  t<-rbinom(n,1,plogis(.2+.5*x-.4*z+.3*u+o))
  y<-switch(family,gaussian=1+t+x+rnorm(n),binomial=rbinom(n,1,plogis(-.2+.4*t+.3*x)),poisson=rpois(n,exp(.1+.3*t-.2*z)))
  alpha<-c(.15,.45,-.35,.25)
  col<-function(name,site,id)list(name=name,site=site,factors=list(list(id=id,site=site,code=1L,column=1L)))
  spec<-list(columns=list(col("t","A","e6"),col("x","A","e7"),col("z","B","e8"),col("u","B","e9")),intercept=1L,
    coefficients=as.list(alpha),offsets=list("e10"),estimand=estimand)
  if(!is.null(share))spec$share<-share
  plan<-list(formula="y~t+x+z",keys=list(A="A",B="B"),parameters=4L,mode="score-gram",
    columns=list(col("y","A","e1"),col("t","A","e2"),col("x","A","e3"),col("z","B","e4")),ipw=spec)
  values<-list(A=list(e1=y,e2=t,e3=x,e6=t,e7=x),B=list(e4=z,e8=z,e9=u,e10=o))
  parents<-setNames(lapply(c("A","B"),function(site) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-site;p$done<-1:2;p$alignment<-"aligned"
    p$family<-family
    p$expressions<-lapply(values[[site]],function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
    p$roles<-if(site=="A")list(e1="response",e2="predictor",e3="predictor",e6="ipw-response",e7="auxiliary") else
      list(e4="predictor",e8="auxiliary",e9="auxiliary",e10="auxiliary")
    .model_ipw_prepare(p);p
  }),c("A","B"))
  eta<-drop(cbind(1,x,z,u)%*%alpha)+o;e<-plogis(eta)
  w<-switch(estimand,ATE=if(is.null(share))ifelse(t==1,1/e,1/(1-e)) else ifelse(t==1,share/e,(1-share)/(1-e)),
    ATT=ifelse(t==1,1,e/(1-e)),ATC=ifelse(t==1,(1-e)/e,1))
  list(parents=parents,w=w,y=y,t=t,x=x,z=z,u=u,eta=eta,n=n)
}

ipw_totals <- function(out,n) {
  actual<-numeric()
  for(item in out$A$layout) {
    name<-strsplit(item$name,"#",fixed=TRUE)[[1]][1];if(name=="count")next
    components<-if(is.null(item$components))list(item$parts) else item$components
    for(parts in components) {
      a<-parts$A$id;b<-parts$B$id
      value<-sum(.model_values(out$A,a,seq_len(n))[[1]]*.model_values(out$B,b,seq_len(n))[[1]])*out$A$scales[[a]]*out$B$scales[[b]]+
        n*out$A$means[[a]]*out$B$means[[b]]
      actual[name]<-(if(is.na(actual[name]))0 else actual[name])+value
    }
  }
  actual
}

test_that("separable propensity weights reproduce weighted moments for every estimand", {
  for(case in list(list("ATE",NULL),list("ATE",.4),list("ATT",NULL),list("ATC",NULL))) {
    f<-ipw_fixture(case[[1]],case[[2]]);n<-f$n
    for(p in f$parents).model_products(p)
    actual<-ipw_totals(f$parents,n)
    v<-cbind(f$y,f$t,f$x,f$z);w<-f$w
    expected<-c(mass=sum(w),setNames(colSums(v*w),paste0("mean:",1:4)))
    for(i in 1:4)for(j in seq_len(i))expected[paste(i,j,sep=":")]<-sum(w*v[,i]*v[,j])
    propensity<-cbind(f$x,f$z,f$u)
    for(k in 1:3)expected[paste0("ipw:",k+1L)]<-sum(w*propensity[,k]^2)
    expect_equal(unname(actual[names(expected)]),unname(expected),tolerance=1e-11)
    expect_lte(length(f$parents$A$ipw_factors),3L)
    expect_identical(length(f$parents$A$ipw_factors),length(f$parents$B$ipw_factors))
  }
})

test_that("public IPW identity factors vanish while private eligibility stays on every owner", {
  for(case in list(list("ATE",NULL),list("ATE",.4),list("ATT",NULL),list("ATC",NULL)))for(private in c(FALSE,TRUE)) {
    f<-ipw_fixture(case[[1]],case[[2]]);parents<-f$parents;sites<-c('A','B','C');n<-f$n
    p<-new.env(parent=emptyenv());p$n<-n;p$site<-'C';p$expressions<-list(e9=parents$B$expressions$e9);p$roles<-list(e9='auxiliary')
    parents$B$expressions$e9<-NULL;parents$B$roles$e9<-NULL;parents$C<-p
    plan<-parents$A$plan;plan$keys<-as.list(setNames(sites,sites))
    plan$ipw$columns[[4]]$site<-'C';plan$ipw$columns[[4]]$factors[[1]]$site<-'C'
    masks<-setNames(lapply(1:3,function(j)if(private)seq_len(n)%%(j+4)!=0 else rep(TRUE,n)),sites)
    keep<-Reduce(`&`,masks)
    replies<-lapply(sites,function(site) {
      p<-parents[[site]];p$plan<-plan;p$mask<-masks[[site]];p$admitted<-TRUE;p$eligible<-sum(keep)
      p$eligibility<-list(eligible=as.numeric(p$mask),treated=as.numeric(p$mask&f$t==1))
      p$private_counts<-list(c(eligible=sum(keep),treated=sum(keep&f$t==1)))
      .model_ipw_prepare(p);.model_chain_products(p)
    })
    expect_true(all(vapply(parents,function(p)length(p$plan$ipw_terms[[1]])==if(case[[1]]=='ATE'&&is.null(case[[2]]))0L else 1L,logical(1))))
    values<-numeric()
    add<-function(name,value){name<-strsplit(name,'#',fixed=TRUE)[[1]][1];values[name]<<-if(is.na(values[name]))value else values[name]+value}
    for(reply in replies)for(name in names(reply$local_totals))add(name,unlist(reply$local_totals[[name]])[1])
    for(g in parents$A$chain_groups)for(j in seq_along(g$names)) {
      expect_setequal(g$route,sites)
      factors<-lapply(sites,function(site)parents[[site]]$chain_factor(g,seq_len(n),if(site==g$last)g$indices[[j]] else NULL))
      add(g$names[j],sum(Reduce(`*`,factors)))
    }
    if(private)expect_true(all(vapply(replies,function(z)!length(z$local_totals),logical(1))))
    v<-cbind(f$y,f$t,f$x,f$z);w<-f$w*keep
    expected<-c(mass=sum(w),setNames(colSums(v*w),paste0('mean:',1:4)))
    for(i in 1:4)for(j in seq_len(i))expected[paste(i,j,sep=':')]<-sum(w*v[,i]*v[,j])
    expect_equal(unname(values[names(expected)]),unname(expected),tolerance=1e-11)
  }
})

test_that("propensity-weighted binomial and Poisson scores combine link and weight factors", {
  for(family in c("binomial","poisson"))for(kind in c("score","information")) {
    f<-ipw_fixture("ATE",NULL,family);n<-f$n;beta<-c(-.1,.3,.2,-.15);design<-cbind(1,f$t,f$x,f$z)
    eta<-drop(design%*%beta);w<-f$w
    request<-list(model="test-pass",kind=kind,coefficients=beta)
    if(family=="binomial") {
      radius<-vapply(f$parents,function(p).model_score_bands(p,list(coefficients=beta))$radius,numeric(1))
      request$radius<-radius;request$tolerance<-1e-12
      request$series<-.model_score_series(f$parents$A,request)$series
    }
    request<-.vert_decode(.model_encode(request))
    out<-lapply(f$parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[["test-pass"]]
    })
    actual<-ipw_totals(out,n)
    mu<-if(family=="binomial")plogis(eta) else exp(eta)
    expected<-if(kind=="score")c(if(family=="binomial")sum(w*log1p(exp(eta))) else sum(w*mu),drop(crossprod(design,w*mu))) else {
      v<-if(family=="binomial")mu*(1-mu) else mu
      h<-crossprod(design*sqrt(w*v));unlist(lapply(1:4,function(i)h[i,seq_len(i)]))
    }
    expect_equal(unname(actual),unname(expected),tolerance=1e-9)
  }
})

test_that("the propensity log-weight pass releases only the sum of log weights", {
  for(case in list(list("ATE",NULL),list("ATT",NULL),list("ATC",NULL))) {
    f<-ipw_fixture(case[[1]],case[[2]]);n<-f$n
    request<-list(model="log-pass",kind="ipw-log",coefficients=list(),tolerance=1e-14)
    if(case[[1]]=="ATE") {
      bands<-lapply(f$parents,function(p).model_score_bands(p,list(ipw=TRUE)))
      request$radius<-lapply(bands,`[[`,"radius")
      request$series<-.model_score_series(f$parents$A,c(request,list(ipw=TRUE)))$series
      expect_lte(abs(sum(vapply(bands,`[[`,numeric(1),"predictor_error"))),1e-12)
    }
    request<-.vert_decode(.model_encode(request))
    out<-lapply(f$parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[["log-pass"]]
    })
    totals<-ipw_totals(out,n)
    logw<-switch(case[[1]],ATE=totals[["1"]]-totals[["2"]]-totals[["3"]],ATT=totals[["1"]]+totals[["2"]],ATC=-totals[["1"]]-totals[["2"]])
    expect_equal(logw,sum(log(f$w)),tolerance=1e-11)
  }
})

test_that("propensity weights refuse unsupported inputs and the row producer", {
  f<-ipw_fixture("ATE",NULL,"binomial");beta<-c(-.1,.3,.2,-.15)
  storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
  expect_error(.model_score_pass(f$parents$A,list(model="row-pass",kind="information",coefficients=beta,producer="row"),storage),
    "coefficient-total producer")
  expect_error(.model_ipw_terms(list(estimand="ATT",share=.5),c(0,1),TRUE),"Stabilized")
  expect_error(.model_ipw_terms(list(estimand="ATX"),c(0,1),TRUE),"estimand")
  g<-ipw_fixture("ATE");p<-g$parents$A;p$expressions$e6$one[1,1]<-2
  expect_error(.model_ipw_prepare(p),"binary treatment")
})

test_that("three-owner Gaussian log-weights are an unweighted likelihood total", {
  f<-ipw_fixture();sites<-c("A","B","C");parents<-f$parents
  p<-new.env(parent=emptyenv());p$id<-"parent";p$n<-f$n;p$site<-"C";p$alignment<-"aligned";p$family<-"gaussian"
  p$expressions<-list(e9=parents$B$expressions$e9);p$roles<-list(e9="auxiliary")
  parents$B$expressions$e9<-NULL;parents$B$roles$e9<-NULL;parents$C<-p
  plan<-parents$A$plan;plan$keys<-as.list(setNames(sites,sites))
  plan$ipw$columns[[4]]$site<-"C";plan$ipw$columns[[4]]$factors[[1]]$site<-"C"
  for(p in parents) {
    p$plan<-plan;p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
    .model_ipw_prepare(p)
  }
  request<-list(model="log-three",kind="ipw-log",coefficients=list(),tolerance=1e-12,ipw=TRUE)
  request$radius<-lapply(parents,function(p).model_score_bands(p,list(ipw=TRUE))$radius)
  request$series<-.model_score_series(parents$A,request)$series
  states<-lapply(parents,function(p) {
    storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
    .model_score_pass(p,request,storage);storage$.models[[request$model]]
  })
  rows<-seq_len(states$A$row_total)
  branches<-lapply(seq_along(states$B$row_branches),function(b) {
    br<-states$B$row_branches[[b]]
    Reduce(`+`,Map(function(i,w)states$C$row_factor(i,rows)*w,br$inputs,states$B$row_combine(b,rows)))
  })
  totals<-numeric()
  for(g in states$A$row_groups) {
    co<-states$A$row_combos[[g$combo]]
    value<-Reduce(`+`,Map(`*`,branches[co$branches],states$A$row_combine2(g$combo,rows)))
    for(k in g$outputs)totals[k]<-sum(value*states[[g$owner]]$row_evaluate(k,rows))
  }
  expect_equal(totals[1],sum(log1p(exp(f$eta))),tolerance=1e-10)
  expect_equal(sum(totals[-1]),sum(f$t*f$eta),tolerance=1e-10)
  expect_equal(totals[1]-sum(totals[-1]),sum(log(f$w)),tolerance=1e-10)
})

test_that("the weighted Poisson residual pass releases sum(w*y*mu) and sum(w*mu^2)", {
  f<-ipw_fixture("ATT",NULL,"poisson");n<-f$n;beta<-c(-.1,.3,.2,-.15);design<-cbind(1,f$t,f$x,f$z)
  mu<-exp(drop(design%*%beta));request<-.vert_decode(.model_encode(list(model="residual-pass",kind="residual",coefficients=beta)))
  out<-lapply(f$parents,function(p) {
    storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
    .model_score_pass(p,request,storage);storage$.models[["residual-pass"]]
  })
  expect_equal(unname(ipw_totals(out,n)),c(sum(f$w*f$y*mu),sum(f$w*mu^2)),tolerance=1e-11)
})

test_that("the robust logistic meat pass gives W^2 (y-mu)^2 x x' and the weighted squares", {
  for(case in list(list("ATE",NULL),list("ATE",.4),list("ATT",NULL),list("ATC",NULL))) {
    f<-ipw_fixture(case[[1]],case[[2]],"binomial");n<-f$n;beta<-c(-.1,.3,.2,-.15);design<-cbind(1,f$t,f$x,f$z)
    sw<-rep(1:3,length.out=n)
    for(p in f$parents) {
      p$plan$precise<-TRUE;p$plan$weight<-list(id="e11",site="B",code=1L,column=1L)
      if(p$site=="B")p$expressions$e11<-list(one=matrix(sw,ncol=1),two=matrix(sw,ncol=1))
    }
    request<-list(model="meat-pass",kind="meat",coefficients=beta,tolerance=1e-12)
    request$radius<-vapply(f$parents,function(p).model_score_bands(p,list(coefficients=beta))$radius,numeric(1))
    request$series<-.model_score_series(f$parents$A,request)$series
    expect_setequal(names(request$series),c("mean","information"))
    request<-.vert_decode(.model_encode(request))
    out<-lapply(f$parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[["meat-pass"]]
    })
    mu<-plogis(drop(design%*%beta));W<-f$w*sw;meat<-crossprod(design*(W*(f$y-mu)))
    expected<-c(unlist(lapply(1:4,function(i)meat[i,seq_len(i)])),colSums(W^2*design^2))
    expect_equal(unname(ipw_totals(out,n)),unname(expected),tolerance=1e-9)
  }
  f<-ipw_fixture("ATE",NULL,"binomial")
  expect_error(.model_meat_pass(f$parents$A,list(model="m",coefficients=c(0,0,0,0)),new.env()),"precise two-owner logistic")
})

test_that("the stacked pass gives the outcome score's propensity derivatives and their magnitudes", {
  for(weighted in c(FALSE,TRUE)) {
    f<-ipw_fixture("ATE",NULL,"binomial");n<-f$n;beta<-c(-.1,.3,.2,-.15);design<-cbind(1,f$t,f$x,f$z)
    sw<-if(weighted)rep(1:3,length.out=n) else rep(1,n)
    for(p in f$parents) {
      p$plan$precise<-TRUE
      if(weighted){p$plan$weight<-list(id="e11",site="B",code=1L,column=1L)
        if(p$site=="B")p$expressions$e11<-list(one=matrix(sw,ncol=1),two=matrix(sw,ncol=1))}
    }
    request<-list(model="stack-pass",kind="stack",coefficients=beta,tolerance=1e-12)
    request$radius<-vapply(f$parents,function(p).model_score_bands(p,list(coefficients=beta))$radius,numeric(1))
    request$series<-.model_score_series(f$parents$A,request)$series
    request<-.vert_decode(.model_encode(request))
    out<-lapply(f$parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[["stack-pass"]]
    })
    mu<-plogis(drop(design%*%beta));zd<-cbind(1,f$x,f$z,f$u);eta<-f$eta
    dv<- -f$t*exp(-eta)+(1-f$t)*exp(eta);mag<-abs(dv);expected<-numeric()
    for(k in if(weighted)1:2 else 1L) {
      D<-crossprod(design*(sw^k*dv*(f$y-mu)),zd)
      expected<-c(expected,as.vector(D),colSums(sw^k*mag*design^2),colSums(sw^k*mag*zd^2))
      for(b in 1:4)for(a in 1:4)for(c in seq_len(a))expected<-c(expected,sum(sw^k*dv*mu*(1-mu)*design[,a]*zd[,b]*design[,c]))
      for(b in 1:4)for(c in seq_len(b))for(a in 1:4)expected<-c(expected,sum(sw^k*mag*(f$y-mu)*design[,a]*zd[,b]*zd[,c]))
    }
    expect_equal(unname(ipw_totals(out,n)),unname(expected),tolerance=1e-9)
  }
  f<-ipw_fixture("ATT",NULL,"binomial");for(p in f$parents)p$plan$precise<-TRUE
  expect_error(.model_stack_pass(f$parents$A,list(model="m",coefficients=c(0,0,0,0)),new.env()),"unstabilized ATE")
})

test_that("propensity weights and norm bounds use the same affine coordinates", {
  f<-ipw_fixture();centers<-c(x=50,z=200,u=0);scales<-c(x=16,z=64,u=1)
  alpha<-c(.15-.45*50+.35*200,.45,-.35,.25)
  internal<-c(alpha[1]+sum(alpha[-1]*centers),alpha[-1]*scales)
  for(p in f$parents) {
    for(id in intersect(names(p$expressions),c("e3","e7")))p$expressions[[id]]<-lapply(p$expressions[[id]],function(x)x+50)
    for(id in intersect(names(p$expressions),c("e4","e8")))p$expressions[[id]]<-lapply(p$expressions[[id]],function(x)x+200)
    p$plan$ipw$coefficients<-as.list(alpha)
    p$plan$ipw$coordinates<-list(center=as.list(centers),scale=as.list(scales))
    p$plan$ipw$coordinate_coefficients<-as.list(internal)
    .model_ipw_prepare(p)
    expect_lt(p$ipw_design_radius,8)
    expect_true(all(vapply(p$plan$ipw$bound_columns[-1],function(c)startsWith(c$factors[[1]]$id,"propensitycoordinate"),logical(1))))
  }
  eta<-f$parents$A$ipw_eta+f$parents$B$ipw_eta
  expect_equal(eta,f$eta,tolerance=1e-12)
  weights<-Reduce(`+`,Map(`*`,f$parents$A$ipw_factors,f$parents$B$ipw_factors))
  expect_equal(weights,f$w,tolerance=1e-12)
})

test_that('row moments share admitted factors for complete and private IPW cohorts', {
  for(case in list(list('ATE',NULL),list('ATE',.4),list('ATT',NULL),list('ATC',NULL)))for(private in c(FALSE,TRUE)) {
    f<-ipw_fixture(case[[1]],case[[2]],'binomial');parents<-f$parents;sites<-c('A','B','C');n<-f$n
    p<-new.env(parent=emptyenv());p$n<-n;p$site<-'C';p$family<-'binomial';p$id<-'parent';p$alignment<-'aligned'
    p$expressions<-list(e9=parents$B$expressions$e9);p$roles<-list(e9='auxiliary')
    parents$B$expressions$e9<-NULL;parents$B$roles$e9<-NULL;parents$C<-p
    plan<-parents$A$plan;plan$keys<-as.list(setNames(sites,sites))
    plan$ipw$columns[[4]]$site<-'C';plan$ipw$columns[[4]]$factors[[1]]$site<-'C'
    masks<-setNames(lapply(1:3,function(j)if(private)seq_len(n)%%(j+4)!=0 else rep(TRUE,n)),sites)
    keep<-Reduce(`&`,masks)
    replies<-lapply(sites,function(site) {
      p<-parents[[site]];p$plan<-plan;p$mask<-masks[[site]];p$admitted<-TRUE;p$eligible<-sum(keep)
      p$eligibility<-list(eligible=as.numeric(p$mask),treated=as.numeric(p$mask&f$t==1))
      p$private_counts<-list(c(eligible=sum(keep),treated=sum(keep&f$t==1)))
      # Supply the binary cross-cells that real binomial admission verifies.
      for(y in 0:1)for(t in 0:1) {
        key<-paste0('cell',y,t);p$eligibility[[key]]<-as.numeric(p$mask&f$y==y&f$t==t)
        p$private_counts[[1]][key]<-sum(keep&f$y==y&f$t==t)
      }
      p$eligibility$response<-as.numeric(p$mask&f$y==1)
      p$private_counts[[1]]['response']<-sum(keep&f$y==1)
      .model_ipw_prepare(p);.model_chain_products(p)
    })
    labels<-unlist(replies[[1]]$moment_names);prepared<-list()
    v<-cbind(f$y,f$t,f$x,f$z);w<-f$w*keep
    expected<-c(mass=sum(w),setNames(colSums(v*w),paste0('mean:',1:4)))
    for(i in 1:4)for(j in seq_len(i))expected[paste(i,j,sep=':')]<-sum(w*v[,i]*v[,j])
    for(k in 1:3)expected[paste0('ipw:',k+1L)]<-sum(w*cbind(f$x,f$z,f$u)[,k]^2)
    for(reply in replies)for(full in names(reply$local_totals)) {
      name<-sub('#.*$','',full);expected[name]<-expected[name]-unlist(reply$local_totals[[full]])[1]
    }
    # Exercise complete and nonconsecutive subdivisions of the admitted layout.
    for(order in list(sites,rev(sites),sites[c(2,3,1)]))for(ids in list(seq_along(labels),c(1L,3L,7L,length(labels)))) {
      request<-list(model='row-moments',kind='moments',outputs=as.list(ids),series=list(),site_order=as.list(order))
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
      expect_equal(actual,unname(expected[labels[ids]]),tolerance=1e-10)
      expect_lt(length(A$row_inputs),length(parents$A$layout))
      expect_true(all(vapply(prepared,function(z)!length(z$local_values),logical(1))))
    }
    bad<-request;bad$outputs<-list(0)
    expect_error(.model_score_pass(parents$A,bad,new.env()),'Invalid moment output selection')
  }
})
