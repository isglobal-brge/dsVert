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
  v$radius<-.model_predictor_radius(bound,v$sites);if(v$radius<bound)v$radius<-2*v$radius
  v
}

.model_survival_bands <- function(parent,request) {
  v<-lapply(seq_len(parent$periods),function(j).model_survival_predictor(parent,request,j))
  list(radius=lapply(v,`[[`,"radius"),predictor_error=lapply(v,`[[`,"error"),design_radius=parent$design_radius)
}

# Series kinds of a pass for the model's link. With the complementary log-log
# link the non-event person-periods contribute exact exponentials exp(t), and
# only the event rows (score, event term) and the information need series.
# The observed-information pass (cloglog only) adds the event rows' series of
# u((u-1)e^u+1)/expm1(u)^2 to the Fisher information: the coefficient
# certificate needs the score's Jacobian, which differs from Fisher's.
.model_survival_link <- function(parent)if(is.null(parent$plan$link))"logit" else parent$plan$link
.model_survival_kinds <- function(parent,kind) {
  cloglog<-identical(.model_survival_link(parent),"cloglog")
  if(identical(kind,"observed")) {
    if(!cloglog)stop("The observed-information pass is for the complementary log-log link",call.=FALSE)
    return(c("cinformation","cobserved"))
  }
  kinds<-.model_score_functions(kind)
  if(cloglog)kinds<-unname(c(mean="cmean",information="cinformation",softplus="csoftplus")[kinds])
  kinds
}

.model_survival_series <- function(parent,request) {
  kinds<-.model_survival_kinds(parent,request$kind);out<-list()
  if(length(parent$plan$keys)==3L) {
    # Three owners: one rectangle for every period, so one certified
    # three-owner series per function serves them all.
    radius<-.model_survival_common(parent,request)
    if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
    for(fun in kinds) {
      z<-.model_series3_propose(radius,fun,as.numeric(request$tolerance),parent$series_cache)
      for(j in seq_len(parent$periods))out[[paste0(fun,j)]]<-z
    }
    return(list(series=out))
  }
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

# The common rectangle of a three-owner pass: identical for every period and
# containing every period's shifted predictor at this owner.
.model_survival_common <- function(parent,request) {
  radius<-lapply(seq_len(parent$periods),function(j)as.numeric(unlist(request$radius[[j]])))
  common<-radius[[1]]
  if(length(radius)!=parent$periods||length(common)!=3L||any(!is.finite(common))||
     !all(vapply(radius,identical,logical(1),y=common)))stop("Three-owner survival passes need one rectangle for every period",call.=FALSE)
  for(j in seq_len(parent$periods)) {
    v<-.model_survival_predictor(parent,request,j)
    if(common[match(v$site,v$sites)]<v$radius)stop("The approximation rectangle does not contain the period predictor",call.=FALSE)
  }
  common
}

# Three owners: every period's score functions run on the three-owner graph.
# The time owner shifts its predictor and applies its at-risk indicators, so
# the other owners' factors are shared by the periods; the slope information
# sums the periods at the time owner. Constants are products on the chain.
.model_survival_three <- function(parent,request,storage) {
  k<-parent$periods;kind<-request$kind;size<-length(parent$plan$columns)
  if(identical(.model_survival_link(parent),"cloglog"))return(.model_survival_three_cloglog(parent,request,storage))
  if(kind=="constants")return(.model_survival_chain(parent,request,storage))
  v<-.model_survival_predictor(parent,request,1L);time<-parent$plan$columns[[1]]$site
  radius<-.model_survival_common(parent,request);own<-v$site==time
  kinds<-.model_score_functions(kind);labels<-bases<-character();predictors<-multipliers<-list()
  for(fun in kinds)for(j in seq_len(k)) {
    label<-paste0(fun,j);labels<-c(labels,label);bases[label]<-fun
    predictors[[label]]<-.model_survival_predictor(parent,request,j)
    if(own)multipliers[[label]]<-as.numeric(parent$survival_period>=j)
  }
  outputs<-list();add<-function(fun,indices=integer())outputs[[length(outputs)+1L]]<<-list(fun=fun,indices=indices)
  joint<-list()
  # The fit needs each period's own total only for its effect; slope scores
  # and the objective sum the periods at the time owner, so their rows need
  # not be forwarded once per period.
  if(kind=="gradient") {
    joint$joint_mean<-paste0("mean",seq_len(k))
    for(j in seq_len(k))add(paste0("mean",j),1L)
    for(i in seq_len(size)[-1])add("joint_mean",i)
  }
  if(kind=="objective"){joint$joint_softplus<-paste0("softplus",seq_len(k));add("joint_softplus")}
  if(kind=="information") {
    joint$joint_information<-paste0("information",seq_len(k))
    slopes<-if(size>1L)seq.int(2L,size) else integer()
    for(i in seq_along(slopes))for(j in seq_len(i))add("joint_information",c(slopes[i],slopes[j]))
    for(j in seq_len(k))for(i in seq_len(size))add(paste0("information",j),i)
  }
  request$radius<-as.list(radius)
  .model_row3_pass(parent,request,storage,v,labels,outputs,multipliers,predictors,as.list(bases),joint,vary=time)
}

# Survival constants across three owners: each total is a product of one local
# factor per owner, run through every owner on the keyed chain. Factors are
# named by content at every owner, so all owners derive the same chains.
.model_survival_chain <- function(parent,request,storage) {
  k<-parent$periods;size<-length(parent$plan$columns)
  v<-.model_predictor(parent,rep(0,size));sites<-v$sites;site<-v$site;n<-parent$n;ones<-rep(1,n)
  time<-parent$plan$columns[[1]]$site;own<-site==time;period<-parent$survival_period;y<-.model_response(parent)
  w<-if(!is.null(parent$plan$weight))parent$plan$weight$site else ""
  events<-if(own)as.numeric(period>0&y==1) else ones
  outputs<-list()
  add<-function(value,components,weighted=TRUE) {
    if(weighted&&nzchar(w))components[[w]]<-c(components[[w]],"weight")
    ids<-setNames(vapply(sites,function(s)paste(sort(components[[s]]),collapse="*"),character(1)),sites)
    outputs[[length(outputs)+1L]]<<-list(ids=ids,value=if(weighted)value*v$weight else value)
  }
  at<-function(s,name)setNames(list(name),s)
  for(j in seq_len(k))add(if(own)as.numeric(period==j&y==1) else ones,at(time,paste0("event",j)))
  for(j in seq_len(k))add(if(own)as.numeric(period>=j) else ones,at(time,paste0("risk",j)))
  # Unweighted person-periods, as glm's residual degrees of freedom count rows.
  add(if(own)as.numeric(period) else ones,at(time,"periods"),weighted=FALSE)
  for(i in seq_len(size)) {
    col<-v$cols[[i]];components<-at(time,"events");value<-events
    if(length(col$factors)) {
      components[[col$site]]<-c(components[[col$site]],paste0("column",i))
      if(col$site==site)value<-value*v$x[[i]]
    }
    add(value,components)
  }
  for(s in seq_along(sites)) {
    # An absent offset contributes exactly zero, independently of response,
    # weights and cohort. Do not send an events-times-zero cross product.
    if(!is.null(parent$plan$offsets)&&!any(vapply(parent$plan$offsets,function(e)e$site==sites[s],logical(1)))) {
      add(if(own)rep(0,n) else ones,at(time,"zero"),weighted=FALSE)
      next
    }
    components<-at(time,"events");components[[sites[s]]]<-c(components[[sites[s]]],"offset")
    add(events*if(site==sites[s])v$eta else 1,components)
  }
  .model_chain_outputs(parent,request,storage,outputs,local=TRUE)
}

.model_survival_pass <- function(parent,request,storage) {
  k<-parent$periods;kind<-request$kind
  if(!kind%in%c("constants","gradient","objective","information","observed"))stop("Unknown survival pass",call.=FALSE)
  if(length(parent$plan$keys)==3L)return(.model_survival_three(parent,request,storage))
  if(length(parent$plan$keys)>3L)stop("Discrete-time survival across four or more owners needs a wider separable-link producer",call.=FALSE)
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
    kinds<-.model_survival_kinds(parent,kind);cloglog<-identical(.model_survival_link(parent),"cloglog")
    exact<-cloglog&&kind!="information"
    for(j in seq_len(k)) {
      .model_ordinal_cache(parent,request$radius[[j]])
      request_j<-request;request_j$radius<-request$radius[[j]]
      request_j$series<-setNames(lapply(kinds,function(fun)request$series[[paste0(fun,j)]]),kinds)
      vj<-.model_survival_predictor(parent,request,j)
      z<-.model_link_factors(parent,request_j,vj,kinds)
      active<-risk(j);event<-if(own)as.numeric(period==j&y==1) else rep(1,n)
      for(fun in kinds) {
        label<-paste0(fun,j)
        # Complementary log-log event functions act on the period's event rows.
        rows<-if(fun%in%c("cmean","csoftplus","cobserved"))event else active
        functions[[label]]<-lapply(z$functions[[fun]],function(value)value*rows)
        errors[[label]]<-z$errors[[fun]];amplitudes[[label]]<-z$amplitudes[[fun]];approximation[label]<-z$approximation[fun]
      }
      if(exact) {
        # exp(t) on the period's at-risk rows without an event: exact, rank one.
        value<-exp(vj$eta)*v$weight*if(own)active-event else 1
        if(any(!is.finite(value)))stop("The local exponential exceeds numerical range",call.=FALSE)
        functions[[paste0("cexp",j)]]<-list(value)
      }
      if(kind=="observed") {
        # The observed information's weight is u on rows without the event and
        # the series on event rows: one label, so each entry is one cross sum.
        label<-paste0("observed",j)
        functions[[label]]<-c(functions[[paste0("cexp",j)]],functions[[paste0("cobserved",j)]])
        functions[[paste0("cexp",j)]]<-NULL;functions[[paste0("cobserved",j)]]<-NULL
      }
    }
    # One rectangle and one series for every period: the other owner keeps one
    # vector per factor instead of one per period. Joint information totals sum
    # periods, so their components stay distinct.
    common<-kind%in%c("gradient","objective")&&all(vapply(seq_len(k),function(j)identical(request$radius[[j]],request$radius[[1]])&&
      all(vapply(kinds,function(fun)identical(request$series[[paste0(fun,j)]]$b,request$series[[paste0(fun,1)]]$b),logical(1))),logical(1)))
    if(common) {
      base<-unlist(lapply(c(kinds,if(exact)"cexp"),function(fun)setNames(as.list(rep(fun,k)),paste0(fun,seq_len(k)))),recursive=FALSE)
      shared<-list(site=setdiff(v$sites,parent$plan$columns[[1]]$site),base=base)
    } else shared<-NULL
    # Cloglog: exact exponential totals first, then the event-row series totals.
    if(exact&&kind!="observed")for(j in seq_len(k)) {
      if(kind=="gradient")for(i in seq_len(size))add(paste0("cexp",j),i) else add(paste0("cexp",j))
    }
    information<-if(cloglog)"cinformation" else "information"
    if(kind=="gradient")for(j in seq_len(k))for(i in seq_len(size))add(paste0(if(cloglog)"cmean" else "mean",j),i)
    if(kind=="objective")for(j in seq_len(k))add(paste0(if(cloglog)"csoftplus" else "softplus",j))
    if(kind%in%c("information","observed")) {
      # Fisher's totals first; the observed pass then repeats the layout.
      slopes<-if(size>1L)seq.int(2L,size) else integer();aliases<-list()
      for(set in c(information,if(kind=="observed")"observed")) {
        joint<-if(set=="observed")"joint_observed" else "joint_information";members<-paste0(set,seq_len(k))
        functions[[joint]]<-unlist(functions[members],recursive=FALSE)
        aliases[[joint]]<-unlist(lapply(members,function(label)
          lapply(seq_along(functions[[label]]),function(rank)list(label,rank))),recursive=FALSE)
        for(i in seq_along(slopes))for(j in seq_len(i))add(joint,c(slopes[i],slopes[j]))
        for(j in seq_len(k))for(i in seq_len(size))add(members[j],i)
      }
      attr(functions,"aliases")<-aliases
    }
    attr(functions,"shared")<-shared
  }
  .model_factor_pass(parent,request,storage,v,functions,outputs,errors,amplitudes,approximation)
}

# Three-owner cloglog uses the same event series and observed Jacobian as the
# two-owner producer. Rank-one exponentials cover non-event risk rows. Each
# information entry sums its components while they are still protected.
.model_survival_three_cloglog <- function(parent,request,storage) {
  k<-parent$periods;kind<-request$kind
  if(kind=="constants")return(.model_survival_chain(parent,request,storage))
  v<-.model_survival_predictor(parent,request,1L);size<-length(v$cols)
  time<-parent$plan$columns[[1]]$site;own<-v$site==time;y<-.model_response(parent)
  kinds<-.model_survival_kinds(parent,kind);radius<-.model_survival_common(parent,request)
  labels<-bases<-character();predictors<-list()
  for(fun in kinds)for(j in seq_len(k)) {
    label<-paste0(fun,j);labels<-c(labels,label);bases[label]<-fun
    predictors[[label]]<-.model_survival_predictor(parent,request,j)
  }
  request$radius<-as.list(radius)
  z<-.model_row3_links(parent,request,v,labels,predictors,as.list(bases))
  summed<-kind=="gradient"&&isTRUE(request$gradient_sum)
  for(fun in kinds)for(j in seq_len(k)) {
    label<-paste0(fun,j)
    rows<-if(!own)rep(1,parent$n) else if(fun%in%c("cmean","csoftplus","cobserved"))
      as.numeric(parent$survival_period==j&y==1) else as.numeric(parent$survival_period>=j)
    z$factors[[label]]$value<-z$factors[[label]]$value*rows
    # Combine the signed score while rows are still protected. Only the time
    # owner supplies the minus sign, so every owner role has the same graph.
    if(summed&&own&&fun=="cmean")z$factors[[label]]$value<- -z$factors[[label]]$value
    for(site in setdiff(v$sites,time))z$aliases[[site]][[label]]<-paste0(fun,1L)
  }
  if(kind!="information")for(j in seq_len(k)) {
    vj<-predictors[[paste0(kinds[1],j)]]
    rows<-if(own)as.numeric(parent$survival_period>=j)-as.numeric(parent$survival_period==j&y==1) else 1
    value<-exp(vj$eta)*vj$weight*rows
    if(any(!is.finite(value)))stop("The local exponential exceeds numerical range",call.=FALSE)
    label<-paste0("cexp",j);z$series[[label]]<-list(rank=c(1L,1L));z$factors[[label]]<-.model_row3_local(value)
    for(site in setdiff(v$sites,time))z$aliases[[site]][[label]]<-"cexp1"
  }
  outputs<-list();add<-function(fun,indices=integer())outputs[[length(outputs)+1L]]<<-list(fun=fun,indices=indices)
  if(kind=="gradient") {
    if(summed) {
      for(i in seq_len(size)[-1L])add(c(paste0("cexp",seq_len(k)),paste0("cmean",seq_len(k))),i)
      for(j in seq_len(k))add(paste0(c("cexp","cmean"),j),1L)
    } else for(fun in c("cexp","cmean"))for(j in seq_len(k))for(i in seq_len(size))add(paste0(fun,j),i)
  }
  if(kind=="objective")for(fun in c("cexp","csoftplus"))for(j in seq_len(k))add(paste0(fun,j))
  if(kind%in%c("information","observed")) {
    slopes<-seq_len(size)[-1L]
    for(set in c("cinformation",if(kind=="observed")"observed")) {
      members<-if(set=="observed")lapply(seq_len(k),function(j)paste0(c("cexp","cobserved"),j)) else lapply(seq_len(k),function(j)paste0(set,j))
      for(i in seq_along(slopes))for(j in seq_len(i))add(unlist(members),c(slopes[i],slopes[j]))
      for(j in seq_len(k))for(i in seq_len(size))add(members[[j]],i)
    }
  }
  .model_row3_pass(parent,request,storage,v,names(z$series),outputs,prepared=z)
}
