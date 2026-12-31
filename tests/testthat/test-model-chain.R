test_that("multi-owner Poisson chains reproduce weighted offset score, information and constants", {
  set.seed(2418); n<-80L; x<-matrix(rnorm(n*3),n,3); y<-rpois(n,2); w<-runif(n,.5,2)
  beta<-c(.2,.1,-.2,.3); design<-cbind(1,x)
  column<-function(name,site)list(name=name,site=site,
    factors=list(list(id=name,site=site,code=1L,column=1L)))
  for(owners in c(3L,5L,10L))for(ipw in if(owners==3L)c(FALSE,TRUE) else FALSE) {
    sites<-LETTERS[seq_len(owners)];offsets<-matrix(rnorm(n*owners,sd=.02),n,owners)
    plan<-list(formula="y~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=4L,
      columns=c(list(column("y",sites[2])),lapply(1:3,function(j)column(paste0("x",j),sites[j]))),
      weight=list(id="weight",site=sites[3],code=1L,column=1L))
    treatment<-rep(0:1,length.out=n);propensity<-.03*rowSums(x)
    if(ipw)plan$ipw<-list(estimand="ATE")
    total_weight<-w*if(ipw)ifelse(treatment==1,1/plogis(propensity),1/plogis(-propensity)) else 1
    parents<-setNames(lapply(seq_along(sites),function(k) {
      p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[k]
      p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
      p$alignment<-"aligned";p$family<-"poisson"
      values<-list(offset=offsets[,k]);p$roles<-list(offset="offset")
      if(k<=3L){id<-paste0("x",k);values[[id]]<-x[,k];p$roles[[id]]<-"predictor"}
      if(k==2L){values$y<-y;p$roles$y<-"response"}
      if(k==3L){values$weight<-w;p$roles$weight<-"weight"}
      p$expressions<-lapply(values,function(v)list(one=matrix(v,ncol=1),two=matrix(v,ncol=1)))
      if(ipw) {
        eta<-if(k<=3L).03*x[,k] else rep(0,n)
        parts<-.model_ipw_terms(plan$ipw,treatment,k==2L)
        p$ipw_factors<-list(parts[[1]],parts[[2]]*exp(-eta),parts[[3]]*exp(eta))
      }
      p
    }),sites)
    for(kind in c("score","information","constants","residual")) {
      coefficients<-if(kind=="constants")rep(0,4) else beta
      states<-lapply(parents,function(parent) {
        storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
        .model_score_pass(parent,list(model="test-chain",kind=kind,coefficients=coefficients),storage)
        storage$.models[["test-chain"]]
      })
      actual<-numeric()
      for(g in states[[1]]$chain_groups)for(j in seq_along(g$outputs)) {
        factors<-lapply(sites,function(site)states[[site]]$chain_factor(g,seq_len(states[[site]]$n),
          if(site==g$last)g$indices[[j]] else integer()))
        actual[g$outputs[j]]<-sum(Reduce(`*`,factors))
      }
      mean<-exp(drop(design%*%beta)+rowSums(offsets));mu<-total_weight*mean
      expected<-if(kind=="score")c(sum(mu),drop(crossprod(design,mu))) else if(kind=="information") {
        h<-crossprod(design*sqrt(mu));unlist(lapply(1:4,function(i)h[i,seq_len(i)]))
      } else if(kind=="residual")c(sum(total_weight*y*mean),sum(total_weight*mean^2)) else
        c(sum(total_weight*ifelse(y==0,0,y*log(y))),sum(total_weight*lgamma(y+1)),
        colSums(offsets*(total_weight*y)),sum(total_weight*exp(rowSums(offsets))))
      expect_equal(actual,unname(expected),tolerance=1e-12)
    }
  }
})

test_that("multi-owner admission chains end at each counting owner and the first owner counts N", {
  p<-list(keys=list(A="ka",B="kb",C="kc"),counts=list(A=list("eligible","e1:1","e1:2"),B=list("eligible"),
    C=c(list("eligible"),as.list(sprintf("e3:%d",1:20)))))
  chains<-.model_admission_layout(p)
  expect_length(chains,3L)
  expect_identical(chains[[1]]$route,c("B","C","A"));expect_identical(chains[[1]]$counts,c("eligible","e1:1","e1:2"))
  expect_identical(chains[[2]]$route,c("A","B","C"));expect_identical(chains[[2]]$counts,sprintf("e3:%d",1:16))
  expect_identical(chains[[3]]$counts,sprintf("e3:%d",17:20))
})

test_that("admission chain vectors are lane-major local indicators and counts stay on the server", {
  seen<-list()
  testthat::local_mocked_bindings(.callMpcTool=function(command,input,...) {
    seen[[length(seen)+1L]]<<-input
    if(input$Action=="begin")return(list(n=8L))
    if(input$Action=="admission-counts")return(list(counts=list(5,2),messages=list()))
    list(ok=TRUE)
  },.dsvert_disclosure_settings=function()list(nfilter.subset=3,nfilter.tab=3,nfilter.glm=.33),.package="dsVert")
  state<-new.env(parent=emptyenv());state$n<-4L;state$alignment<-"a";state$root<-"root"
  state$admission_plan<-list(session="s",keys=list(A="ka",B="kb",C="kc"),parameters=2L)
  state$admission_chains<-list(list(last="C",route=c("A","B","C"),counts=c("e3:1","e3:2")))
  state$admission_jobs<-"job";state$private_counts<-vector("list",1)
  state$eligibility<-list(eligible=c(1,0,1,1),`e3:1`=c(1,0,0,1),`e3:2`=c(0,0,1,0))
  token<-function(x).model_encode(x)
  .model_admission_chain(state,"begin",token(list(chain=1L)),0L)
  expect_identical(unlist(seen[[1]]$Spec$Totals),c("e3:1/0","e3:1/1","e3:1/2","e3:2/0","e3:2/1","e3:2/2"))
  .model_admission_chain(state,"upload",token(list(chain=1L)),0L)
  # Slots 0-7 of 13: lane 0 rows 1-4, lane 1 rows 1-4.
  expect_identical(seen[[2]]$Values,c(1,0,1,1,1,0,1,1))
  .model_admission_chain(state,"upload",token(list(chain=1L)),0L)
  expect_identical(seen[[3]]$Values,c(1,0,1,1,1))
  state$admission_count[1]<-0L
  .model_admission_chain(state,"accumulate",token(list(chain=1L)),0L)
  w<-seen[[4]]$Weights
  expect_identical(w[[1]],c(1,0,0,1,0,0,0,0));expect_identical(w[[2]],c(0,0,0,0,1,0,0,1));expect_identical(w[[6]],rep(0,8))
  .model_admission_chain(state,"accumulate",token(list(chain=1L)),0L)
  expect_identical(seen[[5]]$Weights[[3]],c(1,0,0,1,0));expect_identical(seen[[5]]$Weights[[6]],c(0,0,1,0,0))
  reply<-.model_admission_chain(state,"counts",token(list(chain=1L,peer="kb",message="sealed")),0L)
  expect_null(reply$counts);expect_identical(seen[[6]]$Action,"admission-counts")
  expect_identical(state$private_counts[[1]],c(`e3:1`=5L,`e3:2`=2L))
})

test_that("private cohorts multiply every owner's eligibility into every chain factor", {
  set.seed(2419); n<-60L; x<-matrix(rnorm(n*3),n,3); y<-rpois(n,2); w<-runif(n,.5,2)
  beta<-c(.2,.1,-.2,.3); design<-cbind(1,x); sites<-c("A","B","C")
  masks<-list(A=seq_len(n)%%4!=0,B=seq_len(n)%%5!=1,C=seq_len(n)%%7!=2);joint<-Reduce(`&`,masks)
  column<-function(name,site)list(name=name,site=site,factors=list(list(id=name,site=site,code=1L,column=1L)))
  plan<-list(formula="y~x1+x2+x3",keys=as.list(setNames(sites,sites)),parameters=4L,
    columns=c(list(column("y","B")),lapply(1:3,function(j)column(paste0("x",j),sites[j]))),
    weight=list(id="weight",site="C",code=1L,column=1L))
  parents<-setNames(lapply(seq_along(sites),function(k) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$plan<-plan;p$n<-n;p$site<-sites[k]
    p$done<-which(vapply(.model_pairs(plan$keys),function(pair)p$site%in%pair,logical(1)))
    p$alignment<-"aligned";p$family<-"poisson";p$mask<-masks[[k]];p$eligible<-sum(joint);p$admitted<-TRUE
    values<-list();p$roles<-list()
    id<-paste0("x",k);values[[id]]<-x[,k];p$roles[[id]]<-"predictor"
    if(k==2L){values$y<-y;p$roles$y<-"response"}
    if(k==3L){values$weight<-w;p$roles$weight<-"weight"}
    # As after admission: local columns are zero outside the owner's own eligibility.
    p$expressions<-lapply(values,function(v){v[!masks[[k]]]<-0;list(one=matrix(v,ncol=1),two=matrix(v,ncol=1))})
    p
  }),sites)
  for(kind in c("score","constants")) {
    states<-lapply(parents,function(parent) {
      storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
      out<-.model_score_pass(parent,list(model="test-chain",kind=kind,coefficients=if(kind=="constants")rep(0,4) else beta),storage)
      expect_length(out$local_constants,0L)
      storage$.models[["test-chain"]]
    })
    expect_identical(states$A$grant,NULL);expect_true(states$A$admitted);expect_identical(states$A$eligible,sum(joint))
    actual<-numeric()
    for(g in states[[1]]$chain_groups)for(j in seq_along(g$outputs)) {
      factors<-lapply(sites,function(site)states[[site]]$chain_factor(g,seq_len(n),if(site==g$last)g$indices[[j]] else integer()))
      actual[g$outputs[j]]<-sum(Reduce(`*`,factors))
    }
    mu<-joint*w*exp(drop(design%*%beta))
    expected<-if(kind=="score")c(sum(mu),drop(crossprod(design,mu))) else
      c(sum(joint*w*ifelse(y==0,0,y*log(y))),sum(joint*w*lgamma(y+1)),0,0,0,sum(joint*w))
    expect_equal(actual,unname(expected),tolerance=1e-12)
  }
})

test_that("local family totals accumulate exactly but private cohorts keep their chain", {
  sites<-c("A","B","C");n<-60L
  for(private in c(FALSE,TRUE))for(site in sites) {
    p<-new.env(parent=emptyenv());p$id<-"parent";p$n<-n;p$site<-site;p$alignment<-"aligned"
    p$plan<-list(keys=as.list(setNames(sites,sites)),parameters=1L)
    if(private){p$mask<-rep(c(TRUE,TRUE,FALSE),20);p$eligible<-40L;p$admitted<-TRUE}
    storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
    values<-rep(c(1e16,1,-1e16),20)
    out<-.model_chain_outputs(p,list(model="local-total"),storage,
      list(list(ids=c(A="",B="response",C=""),value=if(site=="B")values else rep(1,n))),local=TRUE)
    if(private){expect_length(out$groups,1L);expect_length(out$local_totals,0L)} else {
      expect_length(out$groups,0L)
      if(site=="B")expect_identical(unlist(out$local_totals[["1"]]),c(20,0)) else expect_length(out$local_totals,0L)
    }
  }
})
