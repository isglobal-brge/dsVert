test_that("score and final information products reproduce weighted offset Poisson", {
  set.seed(92);n<-80L;x<-rnorm(n);z<-rnorm(n);o<-rnorm(n,sd=.2);w<-runif(n,.5,2)
  beta<-c(.3,.2,-.1);design<-cbind(1,x,z);mu<-w*exp(drop(design%*%beta)+o)
  col<-function(name,site,id)list(name=name,site=site,factors=list(list(id=id,site=site,code=1L,column=1L)))
  plan<-list(formula="y~x+z+offset(o)",keys=list(A="A",B="B"),parameters=3L,
    columns=list(col("y","A","e1"),col("x","A","e2"),col("z","B","e3")),
    weight=list(id="e5",site="B",code=1L,column=1L))
  for(kind in c("score","information")) {
    out<-lapply(c("A","B"),function(site) {
      p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-site;p$done<-1:2;p$alignment<-"aligned"
      p$family<-"poisson"
      values<-if(site=="A")list(e1=rep(1,n),e2=x) else list(e3=z,e4=o,e5=w)
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
      p$roles<-if(site=="A")list(e1="response",e2="predictor") else list(e3="predictor",e4="offset",e5="weight")
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,list(model="test-pass",kind=kind,coefficients=beta),storage)
      storage$.models[["test-pass"]]
    });names(out)<-c("A","B")
    actual<-vapply(out[[1]]$layout,function(item) {
      a<-item$components[[1]]$A$id;b<-item$components[[1]]$B$id
      sum(.model_values(out$A,a,seq_len(n))[[1]]*.model_values(out$B,b,seq_len(n))[[1]])*out$A$scales[[a]]*out$B$scales[[b]]
    },numeric(1))
    actual<-actual[vapply(out[[1]]$layout,function(item)item$name!="count#1",logical(1))]
    expect_true(all(lengths(out$A$values)==0L));expect_true(all(lengths(out$B$values)==0L))
    id<-names(out$A$values)[1]
    blocks<-split(seq_len(n),ceiling(seq_len(n)/13))
    pieces<-unlist(lapply(blocks,function(rows).model_values(out$A,id,rows)[[1]]),use.names=FALSE)
    expect_identical(pieces,unname(.model_values(out$A,id,seq_len(n))[[1]]))
    expected<-if(kind=="score")c(sum(mu),drop(crossprod(design,mu))) else {
      h<-crossprod(design*sqrt(mu));unlist(lapply(1:3,function(i)h[i,seq_len(i)]))
    }
    expect_equal(unname(actual),unname(expected),tolerance=1e-12)
    if(kind=="score")for(direction in 1:2) {
      owner<-names(out)[direction];parts<-Filter(function(item)item$direction==direction,out[[1]]$layout)
      expect_length(unique(vapply(parts,function(item)item$components[[1]][[owner]]$id,character(1))),1L)
    }
  }
})

test_that("binomial score and information series compose across both owners", {
  set.seed(93);n<-80L;x<-rnorm(n);z<-rnorm(n);o<-rnorm(n,sd=.2);w<-sample(1:3,n,replace=TRUE)
  beta<-c(.3,.2,-.1);design<-cbind(1,x,z);eta<-drop(design%*%beta)+o;mu<-plogis(eta)
  col<-function(name,site,id)list(name=name,site=site,factors=list(list(id=id,site=site,code=1L,column=1L)))
  plan<-list(formula="y~x+z+offset(o)",keys=list(A="A",B="B"),parameters=3L,
    columns=list(col("y","A","e1"),col("x","A","e2"),col("z","B","e3")),
    weight=list(id="e5",site="B",code=1L,column=1L))
  parents<-lapply(c('A','B'),function(site) {
    p<-new.env(parent=emptyenv());p$id<-'parent';p$plan<-plan;p$n<-n;p$site<-site;p$done<-1:2;p$alignment<-'aligned';p$family<-'binomial'
    values<-if(site=='A')list(e1=rep(1,n),e2=x) else list(e3=z,e4=o,e5=w)
    p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
    p$roles<-if(site=='A')list(e1='response',e2='predictor') else list(e3='predictor',e4='offset',e5='weight')
    p
  });names(parents)<-c('A','B')
  radius<-vapply(parents,function(p).model_score_bands(p,list(coefficients=beta))$radius,numeric(1))
  for(kind in c('score','information')) {
    request<-list(model='test-pass',kind=kind,coefficients=beta,radius=radius,tolerance=1e-12)
    request$series<-.model_score_series(parents[[1]],request)$series
    request<-.vert_decode(.model_encode(request))
    out<-lapply(parents,function(p) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,request,storage);storage$.models[['test-pass']]
    })
    actual<-vapply(out[[1]]$layout,function(item)sum(vapply(item$components,function(parts) {
      a<-parts$A$id;b<-parts$B$id
      sum(.model_values(out$A,a,seq_len(n))[[1]]*.model_values(out$B,b,seq_len(n))[[1]])*out$A$scales[[a]]*out$B$scales[[b]]
    },numeric(1))),numeric(1))
    actual<-actual[vapply(out[[1]]$layout,function(item)item$name!='count#1',logical(1))]
    expected<-if(kind=='score')c(sum(w*log1p(exp(eta))),drop(crossprod(design,w*mu))) else {
      h<-crossprod(design*sqrt(w*mu*(1-mu)));unlist(lapply(1:3,function(i)h[i,seq_len(i)]))
    }
    expect_equal(unname(actual),unname(expected),tolerance=1e-9)
    for(fun in names(request$series))expect_lte(out[[1]]$approximation[fun],1e-12)
  }
})

test_that("resident constants use the response, both offsets and original weights", {
  set.seed(94);n<-64L;y<-rpois(n,2);a<-rnorm(n,sd=.2);b<-rnorm(n,sd=.2);w<-runif(n,.5,2)
  for(family in c("poisson","binomial")) {
    out<-lapply(c("A","B"),function(site) {
      p<-new.env(parent=emptyenv());p$id<-"parent";p$n<-n;p$site<-site;p$done<-1:2;p$alignment<-"aligned";p$family<-family
      p$plan<-list(formula="y~1",keys=list(A="A",B="B"),parameters=1L,
        columns=list(list(name="y",site="A",factors=list(list(id="y",site="A",code=1L,column=1L)))),
        weight=list(id="w",site="B",code=1L,column=1L))
      values<-if(site=="A")list(y=y,o=a) else list(o=b,w=w)
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
      p$roles<-if(site=="A")list(y="response",o="offset") else list(o="offset",w="weight")
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      .model_score_pass(p,list(model="test-constants",kind="constants"),storage)
      storage$.models[["test-constants"]]
    });names(out)<-c("A","B")
    actual<-vapply(out[[1]]$layout,function(item) {
      a<-item$components[[1]]$A$id;b<-item$components[[1]]$B$id
      sum(.model_values(out$A,a,seq_len(n))[[1]]*.model_values(out$B,b,seq_len(n))[[1]])*out$A$scales[[a]]*out$B$scales[[b]]
    },numeric(1))
    expected<-if(family=="poisson")c(sum(w*ifelse(y==0,0,y*log(y))),sum(w*lgamma(y+1)),sum(w*y*a),sum(w*y*b),sum(w*exp(a+b))) else
      c(sum(w*y*a),sum(w*y*b))
    expect_equal(unname(actual),expected,tolerance=1e-12)
  }
})
