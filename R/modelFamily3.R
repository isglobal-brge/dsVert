# Nonlinear catalogue families use the existing three-owner row graph for
# certified link functions and the existing all-owner chain for scalar factors.
# Neither route opens a per-person value or changes its accepted coalition.
.model_family_chain <- function(parent,request,storage,v,outputs) {
  sites<-v$sites;site<-v$site;weight<-parent$plan$weight
  planned<-lapply(outputs,function(out) {
    parts<-out$parts;value<-out$value*v$weight
    if(!is.null(weight))parts[[weight$site]]<-c(parts[[weight$site]],"weight")
    for(i in out$indices) {
      col<-v$cols[[i]]
      if(length(col$factors)) {
        parts[[col$site]]<-c(parts[[col$site]],paste0("column",i))
        if(col$site==site)value<-value*v$x[[i]]
      }
    }
    list(ids=setNames(vapply(sites,function(s)paste(sort(parts[[s]]),collapse="*"),character(1)),sites),value=value)
  })
  .model_chain_outputs(parent,request,storage,planned,local=TRUE)
}

.model_nb_three <- function(parent,request,storage) {
  v<-.model_link_predictor(parent,request);y<-.model_response(parent);theta<-request$theta
  owner<-parent$plan$columns[[1]]$site;own<-owner==v$site;kind<-request$kind
  if(kind%in%c("nb-score-constants","nb-information-constants")) {
    outputs<-list()
    add<-function(name,value,parts=setNames(list(name),owner))
      outputs[[length(outputs)+1L]]<<-list(value=value,parts=parts,indices=integer())
    local<-function(x)if(own)x else rep(1,parent$n)
    if(kind=="nb-score-constants") {
      add("gamma",local(lgamma(y+theta)-lgamma(theta)-lgamma(y+1)))
      add("digamma",local(digamma(theta)-digamma(y+theta)))
      eta0<-.model_predictor(parent,rep(0,length(v$cols)))$eta
      if(isTRUE(request$omit_offsets)&&any(unlist(parent$roles)=="offset"))
        stop("The negative-binomial constants cannot omit a local offset",call.=FALSE)
      for(s in if(isTRUE(request$omit_offsets))character() else v$sites) {
        parts<-setNames(list("response"),owner);parts[[s]]<-c(parts[[s]],"offset")
        add("offset",local(y)*if(v$site==s)eta0 else 1,parts)
      }
      add("saturated",local((y+theta)*log1p(y/theta)-ifelse(y==0,0,y*log(y/theta))-
        lgamma(y+theta)+lgamma(theta)+lgamma(y+1)))
    } else add("trigamma",local(trigamma(theta)-trigamma(y+theta)))
    return(.model_family_chain(parent,request,storage,v,outputs))
  }
  outputs<-list();add<-function(fun,indices=integer())outputs[[length(outputs)+1L]]<<-list(fun=fun,indices=indices)
  if(kind=="score") {
    add("softplusY")
    for(i in seq_along(v$cols))add("meanY",i)
    add("softplus");add("meanY")
  } else if(kind=="information") {
    pairs<-unlist(lapply(seq_along(v$cols),function(i)lapply(seq_len(i),function(j)c(i,j))),recursive=FALSE)
    for(ij in pairs)add("informationY",ij)
    for(ij in pairs)add("mean",ij)
    for(i in seq_along(v$cols))add("mean",i)
    for(i in seq_along(v$cols))add("informationY",i)
    add("informationY");add("mean")
  } else stop("Unknown negative-binomial pass",call.=FALSE)
  labels<-unique(vapply(outputs,`[[`,character(1),"fun"));bases<-setNames(as.list(sub("Y$","",labels)),labels)
  series<-request$series;request$series<-setNames(lapply(labels,function(label)series[[label]] %||% series[[bases[[label]]]]),labels)
  multipliers<-setNames(lapply(labels,function(label)if(own&&endsWith(label,"Y"))y+theta else rep(1,parent$n)),labels)
  .model_row3_pass(parent,request,storage,v,labels,outputs,multipliers,bases=bases,vary=owner)
}

.model_ordinal_three <- function(parent,request,storage) {
  k<-length(parent$plan$levels)-1L;size<-length(parent$plan$columns);kind<-request$kind
  v<-.model_predictor(parent,if(kind=="constants")rep(0,size) else request$coefficients)
  owner<-parent$plan$columns[[1]]$site;own<-owner==v$site;y<-.model_response(parent)
  if(kind=="constants") {
    outputs<-list();add<-function(name,value,indices=integer(),parts=setNames(list(name),owner))
      outputs[[length(outputs)+1L]]<<-list(value=value,indices=indices,parts=parts)
    for(j in seq_len(k+1L))add(paste0("level",j),if(own)as.numeric(y==j) else rep(1,parent$n))
    upper<-if(own)as.numeric(y<=k) else rep(1,parent$n)
    for(i in seq_len(size))add("upper",upper,i)
    for(s in v$sites) {
      parts<-setNames(list("upper"),owner);parts[[s]]<-c(parts[[s]],"offset")
      add("offset",upper*if(v$site==s)v$eta else 1,parts=parts)
    }
    return(.model_family_chain(parent,request,storage,v,outputs))
  }
  kinds<-.model_score_functions(kind);labels<-bases<-character();predictors<-multipliers<-list()
  for(fun in kinds)for(j in seq_len(k)) {
    label<-paste0(fun,j);labels<-c(labels,label);bases[label]<-fun
    predictors[[label]]<-.model_ordinal_predictor(parent,request,j)
    if(own)multipliers[[label]]<-as.numeric(y==j|y==j+1L)
  }
  outputs<-list();joint<-list();add<-function(fun,indices=integer())outputs[[length(outputs)+1L]]<<-list(fun=fun,indices=indices)
  if(kind%in%c("gradient","score"))for(j in seq_len(k))for(i in seq_len(size))add(paste0("mean",j),i)
  if(kind%in%c("objective","score"))for(j in seq_len(k))add(paste0("softplus",j))
  if(kind=="information") {
    joint$joint_information<-paste0("information",seq_len(k));slopes<-seq_len(size)[-1L]
    for(i in seq_along(slopes))for(j in seq_len(i))add("joint_information",c(slopes[i],slopes[j]))
    for(j in seq_len(k))for(i in seq_len(size))add(paste0("information",j),i)
  }
  request$radius<-request$radius[[1L]]
  .model_row3_pass(parent,request,storage,v,labels,outputs,multipliers,predictors,as.list(bases),joint,vary=owner)
}

.model_cloglog_three <- function(parent,request,storage) {
  k<-parent$periods;kind<-request$kind;size<-length(parent$plan$columns)
  if(kind=="constants")return(.model_survival_chain(parent,request,storage))
  exponential<-startsWith(kind,"cloglog-")
  if(exponential)kind<-sub("^cloglog-","",kind)
  v<-.model_survival_predictor(parent,request,1L);owner<-parent$plan$columns[[1]]$site;own<-owner==v$site
  period<-parent$survival_period;y<-.model_response(parent);n<-parent$n
  slopes<-seq_len(size)[-1L]
  pairs<-unlist(lapply(seq_along(slopes),function(i)lapply(seq_len(i),function(j)c(slopes[i],slopes[j]))),recursive=FALSE)
  if(exponential) {
    outputs<-list()
    add<-function(j,indices=integer()) {
      predictor<-.model_survival_predictor(parent,request,j)
      value<-exp(predictor$eta)*if(own)as.numeric(period>=j&!(period==j&y==1)) else 1
      if(any(!is.finite(value)))stop("The local exponential exceeds numerical range",call.=FALSE)
      # Only the time/event owner adds the period intercept or indicator.
      # Other owners have exactly the same exponential factor in every period.
      parts<-setNames(lapply(v$sites,function(s)if(s==owner)paste0("exponential",j) else "exponential"),v$sites)
      outputs[[length(outputs)+1L]]<<-list(value=value,indices=indices,parts=parts)
    }
    if(kind=="gradient")for(j in seq_len(k))for(i in seq_len(size))add(j,i)
    if(kind=="objective")for(j in seq_len(k))add(j)
    if(kind=="observed") {
      # One block per period, combined after protected accumulation on the client.
      for(j in seq_len(k)){for(ij in pairs)add(j,ij);for(i in seq_len(size))add(j,i)}
    }
    return(.model_family_chain(parent,request,storage,v,outputs))
  }
  radius<-.model_survival_common(parent,request)
  kinds<-.model_survival_kinds(parent,kind);labels<-bases<-character();predictors<-multipliers<-list()
  for(fun in kinds)for(j in seq_len(k)) {
    label<-paste0(fun,j);labels<-c(labels,label);bases[label]<-fun
    predictors[[label]]<-.model_survival_predictor(parent,request,j)
    if(own)multipliers[[label]]<-if(fun=="cinformation")as.numeric(period>=j) else as.numeric(period==j&y==1)
  }
  outputs<-list();joint<-list();add<-function(fun,indices=integer())outputs[[length(outputs)+1L]]<<-list(fun=fun,indices=indices)
  if(kind=="gradient")for(j in seq_len(k))for(i in seq_len(size))add(paste0("cmean",j),i)
  if(kind=="objective")for(j in seq_len(k))add(paste0("csoftplus",j))
  if(kind%in%c("information","observed"))for(fun in c("cinformation",if(kind=="observed")"cobserved")) {
    label<-paste0("joint_",fun);joint[[label]]<-paste0(fun,seq_len(k))
    for(ij in pairs)add(label,ij)
    for(j in seq_len(k))for(i in seq_len(size))add(paste0(fun,j),i)
  }
  request$radius<-as.list(radius)
  .model_row3_pass(parent,request,storage,v,labels,outputs,multipliers,predictors,as.list(bases),joint,vary=owner)
}

.model_ipw_log_three <- function(parent,request,storage) {
  v<-.model_ipw_predictor(parent)
  if(request$kind=="ipw-log")return(.model_row3_pass(parent,request,storage,v,"softplus",list(list(fun="softplus",indices=integer()))))
  owner<-parent$plan$ipw$columns[[1]]$site
  multiplier<-if(!parent$ipw_own)rep(1,parent$n) else
    if(parent$plan$ipw$estimand=="ATT")1-parent$ipw_treatment else parent$ipw_treatment
  outputs<-lapply(v$sites,function(s) {
    parts<-setNames(list("treatment"),owner);parts[[s]]<-c(parts[[s]],"predictor")
    list(value=multiplier*if(v$site==s)v$eta else 1,indices=integer(),parts=parts)
  })
  .model_family_chain(parent,request,storage,v,outputs)
}
