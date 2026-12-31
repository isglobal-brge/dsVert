# Inverse-probability weights separate into at most three owner products,
#   w = c0(T) + c1(T) exp(-eta) + c2(T) exp(eta),
# where eta = sum_s eta_s is the propensity predictor at public coefficients
# and the coefficients c are local functions of the treatment at its owner:
#   ATE: 1 + T exp(-eta) + (1-T) exp(eta)          (1/e for treated, 1/(1-e) for controls)
#   ATT: T + (1-T) exp(eta)                        (1 for treated, e/(1-e) for controls)
#   ATC: (1-T) + T exp(-eta)                       ((1-e)/e for treated, 1 for controls)
# Stabilized ATE multiplies treated weights by s=P(T=1) and controls by 1-s.
# No row-level propensity or weight is reconstructed or released.
.model_ipw_terms <- function(spec,treatment,own) {
  estimand<-if(is.null(spec$estimand))"ATE" else spec$estimand
  share<-spec$share
  if(!is.character(estimand)||length(estimand)!=1L||!estimand%in%c("ATE","ATT","ATC"))
    stop("Choose the ATE, ATT or ATC estimand",call.=FALSE)
  if(!is.null(share)&&(estimand!="ATE"||length(share)!=1L||!is.finite(share)||share<=0||share>=1))
    stop("Stabilized weights use a treated share strictly between zero and one",call.=FALSE)
  t<-treatment;one<-rep(1,length(t))
  terms<-switch(estimand,
    ATE=if(is.null(share))list(one,t,1-t) else list(share*t+(1-share)*(1-t),share*t,(1-share)*(1-t)),
    ATT=list(t,NULL,1-t),
    ATC=list(1-t,t,NULL))
  if(!own)terms<-lapply(terms,function(z)if(is.null(z))NULL else one)
  terms
}

.model_ipw_prepare <- function(state) {
  p<-state$plan;spec<-p$ipw;sites<-names(p$keys);site<-state$site
  if(length(sites)<2L)stop("This IPW producer needs at least two owners",call.=FALSE)
  cols<-spec$columns[-1L]
  if(any(vapply(cols,function(x)x$site=="joint",logical(1))))stop("The propensity score needs locally held design columns",call.=FALSE)
  if(spec$intercept==1L)cols<-c(list(list(name="(Intercept)",site=sites[1L],factors=list())),cols)
  beta<-as.numeric(unlist(if(is.null(spec$coordinate_coefficients))spec$coefficients else spec$coordinate_coefficients))
  if(length(beta)!=length(cols)||any(!is.finite(beta)))stop("Invalid propensity coefficients",call.=FALSE)
  basis<-function(col) {
    value<-rep(1,state$n)
    for(f in col$factors)if(f$site==site) {
      b<-state$expressions[[f$id]][[if(f$code==1L)"one" else "two"]]
      if(is.null(b)||f$column<1L||f$column>ncol(b))stop("Invalid propensity design column",call.=FALSE)
      value<-value*b[,f$column]
    }
    value
  }
  x<-lapply(cols,basis)
  if(!is.null(spec$coordinates)) {
    bounds<-spec$columns
    for(i in seq_along(cols)) {
      col<-cols[[i]]
      if(!length(col$factors))next
      index<-match(col$name,vapply(bounds,`[[`,character(1),"name"));id<-paste0("propensitycoordinate",index)
      if(col$site==site) {
        center<-spec$coordinates$center[[col$name]];scale<-spec$coordinates$scale[[col$name]]
        if(length(center)!=1L||length(scale)!=1L||!is.finite(center)||!is.finite(scale)||scale<=0||log2(scale)!=round(log2(scale)))
          stop("Invalid propensity coordinates; refit the propensity model",call.=FALSE)
        x[[i]]<-(x[[i]]-center)/scale
        state$expressions[[id]]<-list(one=matrix(x[[i]],ncol=1L),two=matrix(x[[i]],ncol=1L))
      }
      bounds[[index]]$factors<-list(list(id=id,site=col$site,code=1L,column=1L))
    }
    state$plan$ipw$bound_columns<-bounds
  }
  eta<-magnitude<-norm2<-rep(0,state$n);count<-0L
  for(i in seq_along(cols))if(cols[[i]]$site==site) {
    term<-beta[i]*x[[i]];eta<-eta+term;magnitude<-magnitude+abs(term);norm2<-norm2+x[[i]]^2;count<-count+1L
  }
  for(id in unlist(spec$offsets))if(!is.null(state$expressions[[id]])) {
    term<-state$expressions[[id]]$one[,1];eta<-eta+term;magnitude<-magnitude+abs(term);count<-count+1L
  }
  if(!is.null(state$mask)){eta[!state$mask]<-0;magnitude[!state$mask]<-0;norm2[!state$mask]<-0}
  response<-spec$columns[[1]];own<-response$site==site
  treatment<-if(own)basis(response) else rep(1,state$n)
  if(own&&any(!treatment[if(is.null(state$mask))rep(TRUE,state$n) else state$mask]%in%c(0,1)))
    stop("The propensity response must be a binary treatment",call.=FALSE)
  maximum<-sqrt(max(norm2))*(1+4*(length(cols)+1)*.Machine$double.eps)
  band<-if(maximum==0)0 else 2^ceiling(log2(maximum));if(band<maximum)band<-band*2
  operations<-2*count+2
  gamma<-operations*.Machine$double.eps/(1-operations*.Machine$double.eps)
  # Floating error of the local propensity predictor, plus a few ulps for exp.
  state$ipw_design_radius<-band
  state$ipw_error<-gamma*max(magnitude)+operations*2^-1074
  state$ipw_eta<-eta;state$ipw_treatment<-treatment;state$ipw_own<-own
  terms<-.model_ipw_terms(spec,treatment,own)
  exponent<-list(NULL,exp(-eta),exp(eta))
  factors<-list()
  for(j in seq_along(terms))if(!is.null(terms[[j]]))
    factors[[length(factors)+1L]]<-if(is.null(exponent[[j]]))terms[[j]] else terms[[j]]*exponent[[j]]
  if(any(!is.finite(unlist(factors))))stop("The propensity weights exceed numerical range",call.=FALSE)
  state$ipw_factors<-factors
  for(j in seq_along(factors))state$expressions[[paste0("ipw",j)]]<-list(one=matrix(factors[[j]],ncol=1L))
  state$plan$ipw_terms<-lapply(seq_along(factors),function(j)lapply(sites,function(s)list(id=paste0("ipw",j),site=s,code=1L,column=1L)))
  if(length(sites)>2L) {
    # The first term has no exponential. Its remote factors are identically
    # one by the public estimand, independently of any row. Plain ATE has
    # coefficient one at the treatment owner too. Removing these identities
    # lets the existing product planner share the ordinary moment chains.
    # Private cohorts still multiply every owner's eligibility in the planner.
    estimand<-if(is.null(spec$estimand))"ATE" else spec$estimand
    state$plan$ipw_terms[[1L]]<-if(estimand=="ATE"&&is.null(spec$share))list() else
      Filter(function(f)identical(f$site,response$site),state$plan$ipw_terms[[1L]])
  }
}

.model_ipw_predictor <- function(parent) {
  if(is.null(parent$ipw_eta))stop("This model has no propensity weights",call.=FALSE)
  eta<-parent$ipw_eta;bound<-max(abs(eta))+parent$ipw_error
  radius<-.model_predictor_radius(bound,names(parent$plan$keys));if(radius<bound)radius<-radius*2
  list(eta=eta,error=parent$ipw_error,radius=radius,weight=rep(1,parent$n),
    site=parent$site,sites=names(parent$plan$keys),cols=list(),x=list())
}

# Gaussian likelihood constants need sum(log w). For ATE weights
# log w = softplus(eta) - T*eta (+ log s or log(1-s) when stabilized); ATT
# controls contribute eta and ATC treated rows -eta. Only totals are released.
.model_ipw_log_pass <- function(parent,request,storage) {
  v<-.model_ipw_predictor(parent);estimand<-parent$plan$ipw$estimand
  if(is.null(estimand))estimand<-"ATE"
  if(length(v$sites)==3L) {
    z<-if(estimand=="ATE").model_row3_links(parent,request,v,"softplus") else list(series=list(),factors=list(),approximation=numeric())
    multiplier<-if(!parent$ipw_own)rep(1,parent$n) else if(estimand=="ATT")1-parent$ipw_treatment else parent$ipw_treatment
    for(j in seq_along(v$sites)) {
      label<-paste0("linear",j);z$series[[label]]<-list(rank=c(1L,1L))
      z$factors[[label]]<-.model_row3_local(multiplier*if(v$site==v$sites[j])v$eta else 1)
    }
    outputs<-lapply(names(z$series),function(fun)list(fun=fun,indices=integer()))
    return(.model_row3_pass(parent,request,storage,v,names(z$series),outputs,prepared=z))
  }
  functions<-list();errors<-list();amplitudes<-list();approximation<-numeric()
  if(estimand=="ATE") {
    z<-.model_link_factors(parent,request,v,"softplus")
    functions<-z$functions;errors<-z$errors;amplitudes<-z$amplitudes;approximation<-z$approximation
  }
  multiplier<-if(!parent$ipw_own)rep(1,parent$n) else if(estimand=="ATT")1-parent$ipw_treatment else parent$ipw_treatment
  for(j in 1:2)functions[[paste0("linear",j)]]<-list(multiplier*if(v$site==v$sites[j])v$eta else 1)
  outputs<-lapply(names(functions),function(fun)list(fun=fun,indices=integer()))
  .model_factor_pass(parent,request,storage,v,functions,outputs,errors,amplitudes,approximation)
}

.model_ipw_multiply <- function(parent,functions) {
  if(is.null(parent$plan$ipw))return(functions)
  # Factor k of the link times weight term j keeps one position on both owners.
  lapply(functions,function(factors)unlist(lapply(factors,function(f)
    lapply(parent$ipw_factors,function(w)f*w)),recursive=FALSE))
}
