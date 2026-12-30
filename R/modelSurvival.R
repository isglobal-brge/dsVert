# Discrete-time survival on the person-period risk set, without expanding rows.
# A person whose time falls in period J (intervals (b[j-1], b[j]] as in
# survival::survSplit) contributes logistic terms for periods 1..J, the last
# with the event indicator. Period effects are public shifts of the predictor;
# at-risk and event indicators stay at the owner of the time and event.
.model_survival_periods <- function(time,breaks) 1L+findInterval(time,breaks,left.open=TRUE)

.model_survival_breaks <- function(breaks) {
  b<-as.numeric(unlist(breaks))
  if(!length(b)||any(!is.finite(b))||any(b<=0)||any(diff(b)<=0))
    stop("Survival breaks must be positive, finite and increasing",call.=FALSE)
  b
}

# Admission categories for every period: at risk, events and survivors. The
# joint counts of each must be zero or at least nfilter.tab.
.model_survival_admission <- function(state,breaks) {
  roles<-unlist(state$roles);time<-names(roles)[roles=="time"];response<-names(roles)[roles=="response"]
  if(!length(time)&&!length(response))return(invisible(NULL))
  if(length(time)!=1L||length(response)!=1L)stop("The survival time and event must be held by one owner",call.=FALSE)
  b<-.model_survival_breaks(breaks);t<-state$raw[[time]];event<-state$raw[[response]]
  if(!is.numeric(t)||NCOL(t)!=1L||any(t[state$mask]<=0))stop("Survival times must be positive numbers",call.=FALSE)
  if(is.factor(event))event<-as.numeric(as.integer(event)!=1L)
  if(is.logical(event))event<-as.numeric(event)
  if(!is.numeric(event)||NCOL(event)!=1L||any(!event[state$mask]%in%c(0,1)))stop("The survival event must be binary",call.=FALSE)
  period<-rep(0L,state$n);period[state$mask]<-.model_survival_periods(t[state$mask],b)
  event<-ifelse(state$mask,event,0)
  for(j in seq_len(length(b)+1L)) {
    risk<-as.numeric(period>=j);death<-as.numeric(period==j&event==1)
    state$eligibility[[paste0("risk:",j)]]<-risk
    state$eligibility[[paste0("event:",j)]]<-death
    state$eligibility[[paste0("survive:",j)]]<-risk-death
  }
  state$survival<-list(time=time,response=response,breaks=b)
  invisible(NULL)
}

# After admission every owner knows the joint period counts. Trailing periods
# without people are dropped; a period without events or survivors has no
# finite effect, as glm would show by divergence, and is refused.
.model_survival_counts <- function(state,breaks) {
  byname<-do.call(c,state$private_counts);k<-length(.model_survival_breaks(breaks))+1L
  risk<-byname[paste0("risk:",seq_len(k))];event<-byname[paste0("event:",seq_len(k))]
  survive<-byname[paste0("survive:",seq_len(k))]
  if(anyNA(risk)||anyNA(event)||anyNA(survive))stop("The survival period counts are missing",call.=FALSE)
  periods<-max(c(0L,which(risk>0)))
  if(periods<1L)stop("No admitted person is at risk",call.=FALSE)
  empty<-which(event[seq_len(periods)]==0|survive[seq_len(periods)]==0)
  if(length(empty))stop("Survival period ",empty[1]," has no events or no survivors; choose other breaks",call.=FALSE)
  state$periods<-as.integer(periods)
  invisible(periods)
}

.model_survival_basis <- function(state) {
  s<-state$survival
  if(is.null(s))return(invisible(NULL))
  t<-state$raw[[s$time]];period<-rep(0L,state$n)
  period[state$mask]<-pmin(.model_survival_periods(t[state$mask],s$breaks),state$periods)
  state$survival_period<-period
  invisible(NULL)
}

.model_survival_predictor <- function(parent,request,j) {
  alpha<-as.numeric(unlist(request$periods));k<-parent$periods
  if(length(alpha)!=k||any(!is.finite(alpha))||j<1L||j>k)stop("Supply one finite effect per survival period",call.=FALSE)
  beta<-as.numeric(unlist(request$coefficients))
  if(!length(beta)||beta[1L]!=0)stop("The survival intercept is represented by its period effects",call.=FALSE)
  v<-.model_predictor(parent,beta)
  # The shift sits with the at-risk indicators, so the other owner's factors
  # are the same for every period on a common rectangle.
  if(v$site==parent$plan$columns[[1]]$site) {
    v$eta<-v$eta+alpha[j]
    v$error<-v$error+4*.Machine$double.eps*(abs(alpha[j])+max(abs(v$eta)))
  }
  bound<-max(abs(v$eta))+v$error
  v$radius<-if(bound==0)0 else 2^ceiling(log2(bound));if(v$radius<bound)v$radius<-2*v$radius
  v
}

.model_survival_bands <- function(parent,request) {
  v<-lapply(seq_len(parent$periods),function(j).model_survival_predictor(parent,request,j))
  list(radius=lapply(v,`[[`,"radius"),predictor_error=lapply(v,`[[`,"error"),design_radius=parent$design_radius)
}

.model_survival_series <- function(parent,request) {
  kinds<-.model_score_functions(request$kind);out<-list()
  for(j in seq_len(parent$periods)) {
    v<-.model_survival_predictor(parent,request,j);radius<-as.numeric(unlist(request$radius[[j]]))
    if(length(radius)!=2L||any(!is.finite(radius))||radius[match(v$site,v$sites)]<v$radius)
      stop("The approximation rectangle does not contain the period predictor",call.=FALSE)
    .model_ordinal_cache(parent,radius)
    for(fun in kinds) {
      z<-.model_logistic_series(radius,fun,as.numeric(request$tolerance),cache=parent$series_cache)
      out[[paste0(fun,j)]]<-list(a=lapply(seq_len(z$rank),function(k)as.list(z$a[,k])),
        b=lapply(seq_len(z$rank),function(k)as.list(z$b[,k])),error=z$error)
    }
  }
  list(series=out)
}

.model_survival_pass <- function(parent,request,storage) {
  k<-parent$periods;kind<-request$kind
  if(!kind%in%c("constants","gradient","objective","information"))stop("Unknown survival pass",call.=FALSE)
  size<-length(parent$plan$columns)
  v<-.model_predictor(parent,if(kind=="constants")rep(0,size) else request$coefficients)
  own<-parent$plan$columns[[1]]$site==v$site;n<-parent$n
  period<-if(own)parent$survival_period else NULL;y<-.model_response(parent)
  risk<-function(j)if(own)as.numeric(period>=j) else rep(1,n)
  functions<-errors<-amplitudes<-list();approximation<-numeric();outputs<-list()
  add<-function(fun,indices=integer())outputs[[length(outputs)+1L]]<<-list(fun=fun,indices=indices)
  if(kind=="constants") {
    for(j in seq_len(k)) {
      fun<-paste0("event",j);functions[[fun]]<-list(v$weight*if(own)as.numeric(period==j&y==1) else 1);add(fun)
    }
    for(j in seq_len(k)) {fun<-paste0("risk",j);functions[[fun]]<-list(v$weight*risk(j));add(fun)}
    # Unweighted person-periods, as glm's residual degrees of freedom count rows.
    functions$periods<-list(if(own)as.numeric(period) else rep(1,n));add("periods")
    events<-if(own)as.numeric(period>0&y==1) else rep(1,n)
    functions$events<-list(v$weight*events)
    for(i in seq_len(size))add("events",i)
    for(s in seq_along(v$sites)) {
      fun<-paste0("offset",s);functions[[fun]]<-list(v$weight*events*if(v$site==v$sites[s])v$eta else 1);add(fun)
    }
  } else {
    kinds<-.model_score_functions(kind)
    for(j in seq_len(k)) {
      .model_ordinal_cache(parent,request$radius[[j]])
      request_j<-request;request_j$radius<-request$radius[[j]]
      request_j$series<-setNames(lapply(kinds,function(fun)request$series[[paste0(fun,j)]]),kinds)
      z<-.model_link_factors(parent,request_j,.model_survival_predictor(parent,request,j),kinds)
      active<-risk(j)
      for(fun in kinds) {
        label<-paste0(fun,j)
        functions[[label]]<-lapply(z$functions[[fun]],function(value)value*active)
        errors[[label]]<-z$errors[[fun]];amplitudes[[label]]<-z$amplitudes[[fun]];approximation[label]<-z$approximation[fun]
      }
    }
    # One rectangle and one series for every period: the other owner keeps one
    # vector per factor instead of one per period. Joint information totals sum
    # periods, so their components stay distinct.
    common<-kind!="information"&&all(vapply(seq_len(k),function(j)identical(request$radius[[j]],request$radius[[1]])&&
      all(vapply(kinds,function(fun)identical(request$series[[paste0(fun,j)]]$b,request$series[[paste0(fun,1)]]$b),logical(1))),logical(1)))
    if(common) {
      base<-unlist(lapply(kinds,function(fun)setNames(as.list(rep(fun,k)),paste0(fun,seq_len(k)))),recursive=FALSE)
      shared<-list(site=setdiff(v$sites,parent$plan$columns[[1]]$site),base=base)
    } else shared<-NULL
    if(kind=="gradient")for(j in seq_len(k))for(i in seq_len(size))add(paste0("mean",j),i)
    if(kind=="objective")for(j in seq_len(k))add(paste0("softplus",j))
    if(kind=="information") {
      functions$joint_information<-unlist(functions[paste0("information",seq_len(k))],recursive=FALSE)
      attr(functions,"aliases")<-list(joint_information=unlist(lapply(seq_len(k),function(j)
        lapply(seq_along(functions[[paste0("information",j)]]),function(rank)list(paste0("information",j),rank))),recursive=FALSE))
      slopes<-if(size>1L)seq.int(2L,size) else integer()
      for(i in seq_along(slopes))for(j in seq_len(i))add("joint_information",c(slopes[i],slopes[j]))
      for(j in seq_len(k))for(i in seq_len(size))add(paste0("information",j),i)
    }
    attr(functions,"shared")<-shared
  }
  .model_factor_pass(parent,request,storage,v,functions,outputs,errors,amplitudes,approximation)
}
