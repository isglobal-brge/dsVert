.model_score_functions <- function(kind) {
  switch(kind, information="information", gradient="mean", `gradient-sum`="mean", objective="softplus",
    score=c("mean","softplus"), meat=c("mean","information"), stack=c("mean","information"), stop("Unknown model pass",call.=FALSE))
}

# Cross derivatives for stacked (propensity-aware) standard errors of an
# ATE-weighted logistic outcome: with v = T(1+exp(-eta)) + (1-T)(1+exp(eta))
# and u the prior weight, D_k = sum_i u^k (dv/deta)(y - mu) x_i z_i', where
# dv/deta = -T exp(-eta) + (1-T) exp(eta) has two owner terms, y - mu uses the
# certified mean series and z is the propensity design. D_1 is the outcome
# score's derivative in the propensity coefficients and -D_2' the cross meat
# of the two scores. The pass also returns sum u^k |dv/deta| x_a^2 and
# sum u^k |dv/deta| z_b^2, which bound every entry's errors, and the first
# derivatives of D_k in the outcome and propensity coefficients:
# T_k[a,b,c] = sum u^k (dv/deta) mu(1-mu) x_a z_b x_c and
# W_k[a,b,c] = sum u^k |dv/deta| (y - mu) x_a z_b z_c.
.model_stack_pass <- function(parent,request,storage) {
  spec<-parent$plan$ipw
  if(!identical(parent$family,"binomial")||!isTRUE(parent$plan$precise)||length(parent$plan$keys)!=2L||is.null(spec))
    stop("Stacked standard errors need a precise two-owner IPW logistic model",call.=FALSE)
  if(!identical(spec$estimand %||% "ATE","ATE")||!is.null(spec$share))
    stop("Stacked standard errors are available for unstabilized ATE weights",call.=FALSE)
  v<-.model_link_predictor(parent,request);w<-v$weight;site<-v$site;n<-parent$n
  z<-.model_link_factors(parent,request,v,c("mean","information"))
  own<-parent$plan$columns[[1L]]$site==site;y<-.model_response(parent)
  local<-function(value)if(own)value else rep(1,n)
  first<-site==v$sites[1L];sign<-if(first)-1 else 1
  eta<-parent$ipw_eta;t<-if(isTRUE(parent$ipw_own))parent$ipw_treatment else NULL
  # dv/deta's two owner terms, and their absolute values.
  terms<-list(if(is.null(t))exp(-eta) else -t*exp(-eta),if(is.null(t))exp(eta) else (1-t)*exp(eta))
  magnitude<-list(if(is.null(t))exp(-eta) else t*exp(-eta),terms[[2]])
  cols<-spec$columns[-1L];if(identical(as.integer(spec$intercept),1L))cols<-c(list(list(name="(Intercept)",site=v$sites[1L],factors=list())),cols)
  basis<-function(col) {
    value<-rep(1,n)
    for(f in col$factors)if(f$site==site) {
      b<-parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]]
      if(is.null(b)||f$column<1L||f$column>ncol(b))stop("Invalid propensity design column",call.=FALSE)
      value<-value*b[,f$column]
    }
    value
  }
  zb<-lapply(cols,basis);powers<-if(is.null(parent$plan$weight))1L else 1:2
  functions<-list();outputs<-list()
  for(k in powers) {
    uk<-w^k;mean<-lapply(z$functions$mean,function(f)sign*f*w^(k-1L))
    for(b in seq_along(cols)) {
      label<-paste0("stack",k,"_",b)
      functions[[label]]<-unlist(lapply(terms,function(term)c(list(uk*local(y)*term*zb[[b]]),lapply(mean,function(f)f*term*zb[[b]]))),recursive=FALSE)
      for(a in seq_along(v$cols))outputs[[length(outputs)+1L]]<-list(fun=label,indices=a)
    }
    functions[[paste0("absx",k)]]<-lapply(magnitude,function(term)uk*term)
    for(a in seq_along(v$cols))outputs[[length(outputs)+1L]]<-list(fun=paste0("absx",k),indices=c(a,a))
    for(b in seq_along(cols)) {
      label<-paste0("absz",k,"_",b);functions[[label]]<-lapply(magnitude,function(term)uk*term*zb[[b]]^2)
      outputs[[length(outputs)+1L]]<-list(fun=label,indices=integer())
    }
    information<-lapply(z$functions$information,function(f)f*w^(k-1L))
    for(b in seq_along(cols)) {
      label<-paste0("tens",k,"_",b)
      functions[[label]]<-unlist(lapply(terms,function(term)lapply(information,function(f)f*term*zb[[b]])),recursive=FALSE)
      for(a in seq_along(v$cols))for(c in seq_len(a))outputs[[length(outputs)+1L]]<-list(fun=label,indices=c(a,c))
    }
    for(b in seq_along(cols))for(c in seq_len(b)) {
      label<-paste0("wt",k,"_",b,"_",c)
      functions[[label]]<-unlist(lapply(magnitude,function(term)c(list(uk*local(y)*term*zb[[b]]*zb[[c]]),
        lapply(mean,function(f)f*term*zb[[b]]*zb[[c]]))),recursive=FALSE)
      for(a in seq_along(v$cols))outputs[[length(outputs)+1L]]<-list(fun=label,indices=a)
    }
  }
  if(any(!is.finite(unlist(functions))))stop("A stacked factor exceeds numerical range",call.=FALSE)
  .model_factor_pass(parent,request,storage,v,functions,outputs,z$errors,z$amplitudes,z$approximation)
}

# Robust (HC0) meat of a precise two-owner logistic model, sum_i W_i^2 (y_i -
# mu_i)^2 x_i x_i', W the prior weight times any IPW weight. For a binary y,
# (y-mu)^2 = y + (1-2y) mu - mu(1-mu), so the certified mean and information
# series suffice; squaring the IPW weights multiplies their owner terms
# pairwise. The squares sum W^2 x_a^2 bound the series error of every entry.
.model_meat_pass <- function(parent,request,storage) {
  if(!identical(parent$family,"binomial")||!isTRUE(parent$plan$precise)||length(parent$plan$keys)!=2L)
    stop("The robust meat pass needs a precise two-owner logistic model",call.=FALSE)
  v<-.model_link_predictor(parent,request);w<-v$weight
  z<-.model_link_factors(parent,request,v,c("mean","information"))
  own<-parent$plan$columns[[1L]]$site==v$site;y<-.model_response(parent)
  local<-function(value)if(own)value else rep(1,parent$n)
  square<-function(factors).model_ipw_multiply(parent,.model_ipw_multiply(parent,list(f=factors)))$f
  # The information part enters with a minus sign, applied at one owner only.
  sign<-if(v$site==v$sites[1L])-1 else 1
  functions<-list(
    meat=c(square(list(w*w*local(y))),square(lapply(z$functions$mean,function(f)f*w*local(1-2*y))),
      square(lapply(z$functions$information,function(f)sign*f*w))),
    square=square(list(w*w)))
  if(any(!is.finite(unlist(functions))))stop("A robust meat factor exceeds numerical range",call.=FALSE)
  cols<-v$cols;pairs<-unlist(lapply(seq_along(cols),function(i)lapply(seq_len(i),function(j)c(i,j))),recursive=FALSE)
  outputs<-c(lapply(pairs,function(ij)list(fun="meat",indices=ij)),lapply(seq_along(cols),function(i)list(fun="square",indices=c(i,i))))
  .model_factor_pass(parent,request,storage,v,functions,outputs,z$errors,z$amplitudes,z$approximation)
}

# Public range bands for separable links. Quarter-octave dyadic steps have
# adjacent ratios from 8/7 to 5/4, coarser than dsBase's 5% range disclosure.
# The certified evaluators already enclose division by non-power-of-two radii.
.model_predictor_radius <- function(bound,sites) {
  if(bound==0)return(0)
  if(length(sites)!=3L)return(2^ceiling(log2(bound)))
  unit<-2^floor(log2(bound))/4
  if(unit==0)return(2^ceiling(log2(bound)))
  radius<-ceiling(bound/unit)*unit
  if(radius<bound)radius<-radius+unit
  radius
}

# Covariate bases stay resident for an optimizer. Every score/information pass
# is derived from the admitted design and an agreed coefficient vector.
.model_predictor <- function(parent,coefficients) {
  required<-which(vapply(.model_pairs(parent$plan$keys),function(pair)parent$site%in%pair,logical(1)))
  if(!setequal(parent$done,required))stop("Finish model admission and preparation before requesting a score",call.=FALSE)
  p<-parent$plan;sites<-names(p$keys);site<-parent$site
  terms<-stats::terms(stats::as.formula(p$formula,env=baseenv()));intercept<-attr(terms,"intercept")==1L
  cols<-p$columns[-1L]
  if(any(vapply(cols,function(x)x$site=="joint",logical(1))))
    stop("This score producer requires locally held design columns",call.=FALSE)
  if(intercept)cols<-c(list(list(name="(Intercept)",site=sites[1],factors=list())),cols)
  beta<-as.numeric(unlist(coefficients))
  if(length(beta)!=length(cols)||any(!is.finite(beta)))stop("Invalid model coefficients",call.=FALSE)
  signature<-.model_encode(as.list(beta))
  if(!is.null(parent$predictor)&&identical(parent$predictor$signature,signature))return(parent$predictor)
  ones<-rep(1,parent$n)
  basis<-function(factors) {
    out<-ones
    for(f in factors)if(f$site==site) {
      b<-parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]]
      if(is.null(b)||f$column<1L||f$column>ncol(b))stop("Invalid score basis",call.=FALSE)
      out<-out*b[,f$column]
    }
    out
  }
  x<-lapply(cols,function(col)basis(col$factors));eta<-magnitude<-rep(0,parent$n)
  if(is.null(parent$design_radius)) {
    own<-which(vapply(cols,function(col)col$site==site,logical(1)))
    maximum<-if(length(own))max(vapply(x[own],function(z)max(abs(z)),numeric(1))) else 0
    band<-if(maximum==0)0 else 2^ceiling(log2(maximum))
    # log2 can round a value just above a power of two down to that power.
    if(band<maximum)band<-2*band
    parent$design_radius<-if(!length(own))0 else band*2^ceiling(log2(length(own))/2)
    if(!is.finite(parent$design_radius))stop("The local design exceeds numerical range",call.=FALSE)
  }
  for(i in seq_along(cols))if(cols[[i]]$site==site) {
    term<-beta[i]*x[[i]];eta<-eta+term;magnitude<-magnitude+abs(term)
  }
  offsets<-names(parent$roles)[unlist(parent$roles)=="offset"]
  for(id in offsets) {
    term<-parent$expressions[[id]]$one[,1];eta<-eta+term;magnitude<-magnitude+abs(term)
  }
  if(!is.null(parent$mask)){eta[!parent$mask]<-0;magnitude[!parent$mask]<-0}
  operations<-2*length(cols)+length(offsets)+2
  gamma<-operations*.Machine$double.eps/(1-operations*.Machine$double.eps)
  error<-gamma*max(magnitude)+operations*2^-1074
  bound<-max(abs(eta))+error
  radius<-.model_predictor_radius(bound,sites)
  if(radius<bound)radius<-2*radius
  if(!is.finite(radius))stop("The local linear predictor exceeds numerical range",call.=FALSE)
  weight<-if(!is.null(p$weight)&&p$weight$site==site)basis(list(p$weight)) else rep(1,parent$n)
  parent$predictor<-list(signature=signature,cols=cols,x=x,eta=eta,error=error,radius=radius,
    beta=beta,weight=weight,site=site,sites=sites)
  parent$predictor
}

.model_score_bands <- function(parent,request) {
  if(isTRUE(request$design)) {
    v<-.model_predictor(parent,request$coefficients)
    if(!is.null(parent$plan$ipw)).model_row_band(parent,v)
    return(list(design_radius=parent$design_radius))
  }
  if(isTRUE(request$ipw)) {
    v<-.model_ipw_predictor(parent)
    return(list(radius=v$radius,predictor_error=v$error,design_radius=parent$ipw_design_radius))
  }
  if(parent$family=="ordinal")return(.model_ordinal_bands(parent,request))
  if(parent$family=="survival")return(.model_survival_bands(parent,request))
  if(!parent$family%in%c("binomial","negative.binomial"))stop("Approximation bands require a binomial model",call.=FALSE)
  v<-.model_link_predictor(parent,request)
  list(radius=v$radius,design_radius=parent$design_radius,predictor_error=v$error)
}

.model_score_series <- function(parent,request) {
  if(isTRUE(request$ipw)) {
    radius<-as.numeric(unlist(request$radius))
    if(length(parent$plan$keys)==3L) {
      if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
      return(list(series=list(softplus=.model_series3_propose(radius,"softplus",as.numeric(request$tolerance),parent$series_cache))))
    }
    z<-.model_logistic_series(radius,"softplus",as.numeric(request$tolerance))
    return(list(series=list(softplus=list(a=lapply(seq_len(z$rank),function(k)as.list(z$a[,k])),
      b=lapply(seq_len(z$rank),function(k)as.list(z$b[,k])),error=z$error))))
  }
  if(parent$family=="ordinal")return(.model_ordinal_series(parent,request))
  if(parent$family=="survival")return(.model_survival_series(parent,request))
  if(!parent$family%in%c("binomial","negative.binomial"))stop("Series require a binomial model",call.=FALSE)
  v<-.model_link_predictor(parent,request);radius<-as.numeric(unlist(request$radius))
  if(length(v$sites)==3L) {
    v<-.model_row3_order(v,request)
    if(length(radius)!=3L||any(!is.finite(radius))||radius[match(v$site,v$sites)]<v$radius)
      stop("The approximation rectangle does not contain the local predictor",call.=FALSE)
    if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
    kinds<-if(parent$family=="negative.binomial"&&request$kind=="information")c("mean","information") else .model_score_functions(request$kind)
    out<-lapply(kinds,function(kind).model_series3_propose(radius,kind,as.numeric(request$tolerance),parent$series_cache))
    names(out)<-kinds
    return(list(series=out))
  }
  if(length(radius)!=2L||any(!is.finite(radius))||radius[match(v$site,v$sites)]<v$radius)
    stop("The approximation rectangle does not contain the local predictor",call.=FALSE)
  if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
  kinds<-if(parent$family=="negative.binomial"&&request$kind=="information")c("mean","information") else .model_score_functions(request$kind)
  out<-lapply(kinds,function(kind) {
    z<-.model_logistic_series(radius,kind,as.numeric(request$tolerance),cache=parent$series_cache)
    list(a=lapply(seq_len(z$rank),function(k)as.list(z$a[,k])),
      b=lapply(seq_len(z$rank),function(k)as.list(z$b[,k])),error=z$error)
  });names(out)<-kinds
  list(series=out)
}

.model_series_error <- function(coefficients,input_error) {
  degree<-length(coefficients)-1L;k<-0:degree;eps<-.Machine$double.eps
  gamma<-5*eps/(1-5*eps);denominator<-1-gamma*(degree+1)^2
  if(denominator<=0)return(Inf)
  # A local Clenshaw rounding error at stage k enters the final polynomial
  # multiplied by T_k(x), whose magnitude is <=1 on the whole interval.
  gamma*sum((2*k^2+2*k+1)*abs(coefficients))/denominator+
    sum(k^2*abs(coefficients))*input_error
}

.model_score_pass <- function(parent,request,storage) {
  if(identical(request$kind,"moments"))return(.model_row3_moments(parent,request,storage))
  # Expanded weight factors share one link basis; the row graph keys inputs by basis.
  if(identical(request$producer,"row")&&!is.null(parent$plan$ipw)&&length(parent$plan$keys)!=3L)
    stop("Propensity-weighted scores use the coefficient-total producer",call.=FALSE)
  if(identical(request$kind,"ipw-log"))return(.model_ipw_log_pass(parent,request,storage))
  if(parent$family=="ordinal")return(.model_ordinal_pass(parent,request,storage))
  if(parent$family=="survival")return(.model_survival_pass(parent,request,storage))
  if(identical(parent$family,"negative.binomial"))return(.model_nb_pass(parent,request,storage))
  if(!parent$family%in%c("poisson","binomial"))stop("The requested score does not match the admitted family",call.=FALSE)
  if(identical(request$kind,"residual")&&parent$family=="poisson")return(.model_poisson_residual_pass(parent,request,storage))
  if(identical(request$kind,"meat"))return(.model_meat_pass(parent,request,storage))
  if(identical(request$kind,"stack"))return(.model_stack_pass(parent,request,storage))
  .validate_session_id(request$model)
  if(!is.null(storage$.models[[request$model]]))stop("Use a fresh score pass",call.=FALSE)
  kind<-request$kind
  if(length(parent$plan$keys)>2L&&parent$family=="poisson")return(.model_chain_pass(parent,request,storage))
  if(length(parent$plan$keys)==3L&&parent$family=="binomial"&&!identical(kind,"constants")) {
    if(!kind%in%c("score","gradient","objective","information"))stop("Unknown model pass",call.=FALSE)
    v<-.model_predictor(parent,request$coefficients);cols<-v$cols
    indices<-if(kind=="gradient")lapply(seq_along(cols),identity) else if(kind=="objective")list(integer()) else
      if(kind=="score")c(list(integer()),lapply(seq_along(cols),identity)) else
      unlist(lapply(seq_along(cols),function(i)lapply(seq_len(i),function(j)c(i,j))),recursive=FALSE)
    funs<-if(kind=="information")"information" else if(kind=="objective")"softplus" else if(kind=="gradient")"mean" else NULL
    outputs<-lapply(seq_along(indices),function(k)list(fun=if(is.null(funs))(if(k==1L)"softplus" else "mean") else funs,indices=indices[[k]]))
    kinds<-.model_score_functions(kind)
    if(!is.null(parent$plan$ipw)) {
      z<-.model_row3_links(parent,request,v,kinds)
      for(fun in kinds)for(j in seq_along(parent$ipw_factors)) {
        label<-paste0(fun,"_w",j);z$series[[label]]<-z$series[[fun]]
        z$factors[[label]]<-z$factors[[fun]]
        z$factors[[label]]$value<-z$factors[[fun]]$value*parent$ipw_factors[[j]]
      }
      for(fun in kinds)z$factors[[fun]]$error<-z$factors[[fun]]$error+4*.Machine$double.eps*(z$factors[[fun]]$amplitude+z$factors[[fun]]$error)
      outputs<-lapply(outputs,function(o){o$fun<-paste0(o$fun,"_w",seq_along(parent$ipw_factors));o})
      return(.model_row3_pass(parent,request,storage,v,kinds,outputs,prepared=z))
    }
    return(.model_row3_pass(parent,request,storage,v,kinds,outputs))
  }
  if(identical(kind,"constants"))return(.model_constant_pass(parent,request,storage))
  if(!kind%in%c("score","gradient","objective","information"))stop("Unknown model pass",call.=FALSE)
  v<-.model_predictor(parent,request$coefficients)
  p<-parent$plan;sites<-v$sites;site<-v$site;cols<-v$cols;x<-v$x
  functions<-errors<-amplitudes<-list();approximation<-numeric()
  if(parent$family=="poisson") {
    functions$poisson<-list(exp(v$eta)*v$weight)
    if(any(!is.finite(functions$poisson[[1]])))stop("The local exponential exceeds numerical range",call.=FALSE)
  } else if(isTRUE(p$precise)) {
    z<-.model_link_factors(parent,request,v,.model_score_functions(kind))
    functions<-z$functions;errors<-z$errors;amplitudes<-z$amplitudes;approximation<-z$approximation
  } else {
    radius<-as.numeric(unlist(request$radius));own<-match(site,sites)
    if(length(radius)!=2L||any(!is.finite(radius))||radius[own]<v$radius)
      stop("The approximation rectangle does not contain the local predictor",call.=FALSE)
    if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
    kinds<-.model_score_functions(kind)
    for(fun in kinds) {
      proposed<-request$series[[fun]]
      factors<-lapply(proposed[c("a","b")],function(cols) {
        value<-do.call(cbind,lapply(cols,unlist));storage.mode(value)<-"double";value
      })
      z<-.model_logistic_series(radius,fun,as.numeric(request$tolerance),factors,parent$series_cache)
      approximation[fun]<-z$error
      coefficients<-if(own==1L)z$a else z$b
      input<-if(radius[own]==0)rep(0,parent$n) else v$eta/radius[own]
      input_error<-if(radius[own]==0)0 else v$error/radius[own]
      functions[[fun]]<-lapply(seq_len(z$rank),function(k).model_series_value(input,coefficients[,k])*v$weight)
      errors[[fun]]<-vapply(seq_len(z$rank),function(k).model_series_error(coefficients[,k],input_error),numeric(1))
      amplitudes[[fun]]<-colSums(abs(coefficients))*(1+4*nrow(coefficients)*.Machine$double.eps)
    }
  }
  functions<-.model_ipw_multiply(parent,functions)
  if(identical(request$producer,"row"))return(.model_row_pass(parent,request,storage,v,functions,errors,amplitudes,approximation))
  indices<-if(kind=="gradient")lapply(seq_along(cols),identity) else if(kind=="objective")list(integer()) else
    if(kind=="score")c(list(integer()),lapply(seq_along(cols),identity)) else
    unlist(lapply(seq_along(cols),function(i)lapply(seq_len(i),function(j)c(i,j))),recursive=FALSE)
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-parent$n;state$alignment<-parent$alignment
  state$site<-site;state$generic<-TRUE;state$done<-integer();state$values<-list();state$layout<-list()
  state$expressions<-parent$expressions;state$plan<-p
  .model_inherit_admission(parent,state)
  state$plan$pass<-request;state$plan$pass$parent<-parent$id
  state$function_error<-errors;state$function_amplitude<-amplitudes;state$approximation<-approximation
  state$products<-list()
  state$value_factory<-function(id,rows) {
    if(id=="one")return(rep(1,length(rows)))
    product<-state$products[[id]]
    value<-functions[[product$fun]][[product$rank]][rows]
    for(i in product$indices)value<-value*x[[i]][rows]
    if(any(!is.finite(value)))stop("An information product exceeds numerical range",call.=FALSE)
    value
  }
  for(k in seq_along(indices)) {
    index<-indices[[k]]
    active<-unique(vapply(cols[index],`[[`,character(1),"site"))
    owner<-if(length(active)==1L)setdiff(sites,active) else sites[2]
    if(!length(active))owner<-sites[2]
    fun<-if(parent$family=="poisson")"poisson" else if(kind=="information")"information" else if(kind=="objective"||(kind=="score"&&k==1L))"softplus" else "mean"
    components<-lapply(seq_along(functions[[fun]]),function(rank) {
      parts<-setNames(lapply(sites,function(s) {
        own<-index[vapply(cols[index],function(col)length(col$factors)>0L&&col$site==s,logical(1))]
        list(id=paste0("v",digest::digest(list(fun,rank,sort(own)),algo="sha256")),indices=own)
      }),sites)
      id<-parts[[site]]$id
      if(!id%in%names(state$values)) {
        state$products[[id]]<-list(fun=fun,rank=rank,indices=parts[[site]]$indices)
        state$values[[id]]<-numeric()
      }
      parts
    })
    state$layout[[k]]<-list(name=paste0(k,"#1"),components=components,direction=match(owner,sites))
  }
  for(direction in 1:2)if(!any(vapply(state$layout,function(z)z$direction==direction,logical(1)))) {
    id<-"one";state$values[[id]]<-numeric()
    parts<-setNames(rep(list(list(id=id)),2),sites)
    state$layout[[length(state$layout)+1L]]<-list(name="count#1",components=list(parts),direction=direction)
  }
  .model_normalize_pass(state)
  .dsvert_guard_matrix_release(if(is.null(state$eligible))state$n else state$eligible,p$parameters)
  state$planned<-TRUE
  storage$.models[[state$id]]<-state
  list(ready=TRUE)
}

.model_normalize_pass <- function(state) {
  if(is.null(state$value_factory)&&!is.null(state$mask))
    state$values<-lapply(state$values,function(value){value[!state$mask]<-0;value})
  norm<-max(vapply(names(state$values),function(id) {
    value<-if(is.null(state$value_factory))state$values[[id]] else state$value_factory(id,seq_len(state$n))
    if(!is.null(state$mask))value[!state$mask]<-0
    top<-max(abs(value));if(top==0)0 else top*sqrt(mean((value/top)^2))
  },numeric(1)))
  scale<-if(norm==0)1 else 2^ceiling(log2(norm))
  if(!is.finite(scale)||scale==0)stop("The score normalization exceeds numerical range",call.=FALSE)
  state$means<-setNames(rep(0,length(state$values)),names(state$values))
  state$scales<-setNames(rep(scale,length(state$values)),names(state$values))
  if(is.null(state$value_factory))state$values<-lapply(state$values,function(value)value/scale)
  invisible(state)
}

# Likelihood constants use the admitted resident rows and the same weights and
# offsets as every score pass. They never prepare an independent model frame.
.model_constant_pass <- function(parent,request,storage) {
  p<-parent$plan;terms<-stats::terms(stats::as.formula(p$formula,env=baseenv()))
  size<-length(p$columns)-1L+attr(terms,"intercept")
  v<-.model_predictor(parent,rep(0,size));site<-v$site;sites<-v$sites
  if(length(sites)==3L&&!is.null(p$ipw)&&parent$family=="binomial") {
    y<-.model_response(parent);z<-list(series=list(),factors=list(),approximation=numeric());outputs<-list()
    for(s in seq_along(sites)) {
      labels<-character()
      for(j in seq_along(parent$ipw_factors)) {
        fun<-paste0("offset",s,"_w",j);labels<-c(labels,fun)
        z$series[[fun]]<-list(rank=c(1L,1L))
        z$factors[[fun]]<-.model_row3_local(y*(if(site==sites[s])v$eta else 1)*v$weight*parent$ipw_factors[[j]])
      }
      outputs[[s]]<-list(fun=labels,indices=integer())
    }
    return(.model_row3_pass(parent,request,storage,v,names(z$series),outputs,prepared=z))
  }
  if(length(sites)>2L) {
    if(!is.null(p$ipw)) {
      request$coefficients<-as.list(rep(0,size))
      return(.model_chain_pass(parent,request,storage))
    }
    # Binomial offsets across three or more owners: sum w*y*eta_s for every
    # owner s, as content-named chain products (Poisson runs its own chains).
    if(parent$family!="binomial"||!is.null(p$ipw))stop("These likelihood constants need two owners",call.=FALSE)
    response<-p$columns[[1]];w<-if(!is.null(p$weight))p$weight$site else ""
    y<-rep(1,parent$n)
    if(response$site==site)for(f in response$factors)y<-y*parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
    outputs<-lapply(seq_along(sites),function(s) {
      components<-setNames(list("response"),response$site)
      components[[sites[s]]]<-c(components[[sites[s]]],"offset")
      if(nzchar(w))components[[w]]<-c(components[[w]],"weight")
      list(ids=setNames(vapply(sites,function(z)paste(sort(components[[z]]),collapse="*"),character(1)),sites),
        value=y*(if(site==sites[s])v$eta else 1)*v$weight)
    })
    return(.model_chain_outputs(parent,request,storage,outputs))
  }
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-parent$n;state$alignment<-parent$alignment
  state$site<-site;state$generic<-TRUE;state$done<-integer();state$values<-list();state$layout<-list()
  state$expressions<-parent$expressions;state$plan<-p
  .model_inherit_admission(parent,state)
  state$plan$pass<-list(kind="constants",parent=parent$id)
  y<-rep(1,parent$n);response<-p$columns[[1]]
  if(response$site==site) {
    y<-rep(1,parent$n)
    for(f in response$factors)y<-y*parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
  }
  values<-if(parent$family=="poisson")list(
    if(response$site==site)ifelse(y==0,0,y*log(y)) else y,
    if(response$site==site)lgamma(y+1) else y,
    y*if(site==sites[1])v$eta else 1,
    y*if(site==sites[2])v$eta else 1,
    exp(v$eta)) else list(y*if(site==sites[1])v$eta else 1,y*if(site==sites[2])v$eta else 1)
  if(!is.null(p$ipw)) {
    functions<-setNames(lapply(values,function(value)list(value*v$weight)),paste0("constant",seq_along(values)))
    functions<-.model_ipw_multiply(parent,functions)
    return(.model_factor_pass(parent,request,storage,v,functions,
      lapply(names(functions),function(fun)list(fun=fun,indices=integer()))))
  }
  for(k in seq_along(values)) {
    id<-paste0("constant",k);value<-values[[k]]*v$weight
    if(any(!is.finite(value)))stop("A likelihood constant exceeds numerical range",call.=FALSE)
    state$values[[id]]<-value
    parts<-setNames(rep(list(list(id=id)),2),sites)
    state$layout[[k]]<-list(name=paste0(k,"#1"),components=list(parts),direction=1L+(k%%2L))
  }
  .model_normalize_pass(state)
  .dsvert_guard_matrix_release(if(is.null(state$eligible))state$n else state$eligible,p$parameters)
  state$planned<-TRUE
  storage$.models[[state$id]]<-state
  list(ready=TRUE)
}

.model_inherit_admission <- function(parent,state) {
  for(name in c("mask","admitted","admission_plan","eligible","grant","root","private_counts","category_counts","derived_counts"))state[[name]]<-parent[[name]]
  invisible(state)
}

.model_values <- function(state,ids,rows) {
  setNames(lapply(ids,function(id) {
    if(!id%in%names(state$values))stop("A vector is outside the model plan",call.=FALSE)
    if(is.null(state$value_factory))return(state$values[[id]][rows])
    value<-state$value_factory(id,rows)
    if(!is.null(state$mask))value[!state$mask[rows]]<-0
    value/state$scales[[id]]
  }),ids)
}

# sum(w*y*mu) and sum(w*mu^2) at public coefficients: with the released
# sum(w*y^2) they give the weighted Poisson residual sum of squares, which
# bounds how far exact propensity weights move a weighted Poisson score.
.model_poisson_residual_pass <- function(parent,request,storage) {
  if(length(parent$plan$keys)>2L)return(.model_chain_pass(parent,request,storage))
  v<-.model_predictor(parent,request$coefficients);y<-.model_response(parent)
  own<-parent$plan$columns[[1]]$site==v$site;mu<-exp(v$eta)
  functions<-list(cross=list(mu*v$weight*if(own)y else 1),square=list(mu^2*v$weight))
  if(any(!is.finite(unlist(functions))))stop("The local exponential exceeds numerical range",call.=FALSE)
  functions<-.model_ipw_multiply(parent,functions)
  .model_factor_pass(parent,request,storage,v,functions,list(list(fun="cross",indices=integer()),list(fun="square",indices=integer())))
}
