# Shift the local predictor for the NB link without changing the resident design.
.model_link_predictor <- function(parent,request) {
  v<-.model_predictor(parent,request$coefficients)
  if(identical(parent$family,"negative.binomial")) {
    theta<-as.numeric(request$theta)
    if(length(theta)!=1L||!is.finite(theta)||theta<=0)stop("Supply a positive finite theta",call.=FALSE)
    if(v$site==v$sites[1L]) {
      v$eta<-v$eta-log(theta);v$error<-v$error+4*.Machine$double.eps*(abs(log(theta))+max(abs(v$eta)))
      bound<-max(abs(v$eta))+v$error
      v$radius<-if(bound==0)0 else 2^ceiling(log2(bound));if(v$radius<bound)v$radius<-2*v$radius
    }
  }
  if(identical(parent$family,"negative.binomial")||!is.null(parent$plan$ipw)).model_row_band(parent,v)
  v
}

# Dyadic band of the largest local design-row norm, as released for NB. It is
# never wider than the column-maximum band and tightens curvature bounds.
.model_row_band <- function(parent,v) {
  if(is.null(parent$nb_design_radius)) {
    owned<-which(vapply(v$cols,function(col)col$site==v$site,logical(1)))
    top<-if(length(owned))max(vapply(v$x[owned],function(x)max(abs(x)),numeric(1))) else 0
    norm2<-rep(0,parent$n)
    if(top>0)for(i in owned)norm2<-norm2+(v$x[[i]]/top)^2
    maximum<-top*sqrt(max(norm2)/(1-(2*length(owned)+2)*.Machine$double.eps))
    band<-if(maximum==0)0 else 2^ceiling(log2(maximum));if(band<maximum)band<-2*band
    parent$nb_design_radius<-band
  }
  parent$design_radius<-parent$nb_design_radius
  invisible(v)
}

.model_response <- function(parent) {
  col<-parent$plan$columns[[1L]];y<-rep(1,parent$n)
  if(col$site==parent$site)for(f in col$factors)
    y<-y*parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
  y
}

# Each output is a sum of products of locally evaluated, certified factors.
# This uses the same protected cross-sum transport as the GLM score.
.model_factor_pass <- function(parent,request,storage,v,functions,outputs,errors=list(),amplitudes=list(),approximation=numeric()) {
  .validate_session_id(request$model)
  if(!is.null(storage$.models[[request$model]]))stop("Use a fresh score pass",call.=FALSE)
  if(identical(request$producer,"row"))return(.model_row_pass(parent,request,storage,v,functions,errors,amplitudes,approximation,outputs))
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-parent$n;state$alignment<-parent$alignment
  state$site<-v$site;state$generic<-TRUE;state$done<-integer();state$values<-list();state$layout<-list()
  state$expressions<-parent$expressions;state$plan<-parent$plan
  .model_inherit_admission(parent,state)
  state$plan$pass<-request;state$plan$pass$parent<-parent$id
  state$function_error<-errors;state$function_amplitude<-amplitudes;state$approximation<-approximation
  state$products<-list()
  state$value_factory<-function(id,rows) {
    if(id=="one")return(rep(1,length(rows)))
    product<-state$products[[id]];value<-functions[[product$fun]][[product$rank]][rows]
    for(i in product$indices)value<-value*v$x[[i]][rows]
    if(any(!is.finite(value)))stop("A model product exceeds numerical range",call.=FALSE)
    value
  }
  shared<-attr(functions,"shared")
  for(k in seq_along(outputs)) {
    index<-outputs[[k]]$indices;fun<-outputs[[k]]$fun
    active<-unique(vapply(v$cols[index],`[[`,character(1),"site"))
    owner<-if(length(active)==1L)setdiff(v$sites,active) else v$sites[2]
    components<-lapply(seq_along(functions[[fun]]),function(rank) {
      alias<-attr(functions,"aliases")[[fun]][[rank]]
      signature<-if(is.null(alias))list(fun,rank) else alias
      parts<-setNames(lapply(v$sites,function(s) {
        own<-index[vapply(v$cols[index],function(col)length(col$factors)>0L&&col$site==s,logical(1))]
        # Factors declared identical at one site (shared series, local
        # indicators applied elsewhere) keep one vector there.
        label<-signature
        if(!is.null(shared)&&identical(s,shared$site)&&!is.null(shared$base[[label[[1]]]]))label<-list(shared$base[[label[[1]]]],label[[2]])
        list(id=paste0("v",digest::digest(list(label,sort(own)),algo="sha256")),indices=own)
      }),v$sites)
      id<-parts[[v$site]]$id
      state$products[[id]]<-list(fun=fun,rank=rank,indices=parts[[v$site]]$indices);state$values[[id]]<-numeric()
      parts
    })
    state$layout[[k]]<-list(name=paste0(k,"#1"),components=components,direction=match(owner,v$sites))
  }
  for(direction in 1:2)if(!any(vapply(state$layout,function(z)z$direction==direction,logical(1)))) {
    state$values$one<-numeric();parts<-setNames(rep(list(list(id="one")),2),v$sites)
    state$layout[[length(state$layout)+1L]]<-list(name="count#1",components=list(parts),direction=direction)
  }
  .model_normalize_pass(state)
  .dsvert_guard_matrix_release(if(is.null(state$eligible))state$n else state$eligible,state$plan$parameters)
  state$planned<-TRUE;storage$.models[[state$id]]<-state
  list(ready=TRUE)
}

.model_link_factors <- function(parent,request,v,kinds) {
  radius<-as.numeric(unlist(request$radius));own<-match(v$site,v$sites)
  if(length(radius)!=2L||any(!is.finite(radius))||radius[own]<v$radius)
    stop("The approximation rectangle does not contain the local predictor",call.=FALSE)
  if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
  functions<-errors<-amplitudes<-list();approximation<-numeric()
  for(fun in kinds) {
    proposed<-request$series[[fun]]
    factors<-lapply(proposed[c("a","b")],function(cols) {
      value<-do.call(cbind,lapply(cols,unlist));storage.mode(value)<-"double";value
    })
    z<-.model_logistic_series(radius,fun,as.numeric(request$tolerance),factors,parent$series_cache)
    approximation[fun]<-z$error;coefficients<-if(own==1L)z$a else z$b
    input<-if(radius[own]==0)rep(0,parent$n) else v$eta/radius[own]
    functions[[fun]]<-lapply(seq_len(z$rank),function(k)
      .Call("dsvert_series_values",as.double(input),as.double(coefficients[,k]),PACKAGE="dsVert")*v$weight)
    errors[[fun]]<-vapply(seq_len(z$rank),function(k) {
      c<-coefficients[,k];degree<-length(c)-1L;j<-0:degree;gamma<-5*2^-127/(1-5*2^-127)
      # MPFR Clenshaw rounding, conversion to double, and local multiplication.
      gamma*sum((2*j^2+2*j+1)*abs(c))/(1-gamma*(degree+1)^2)+
        4*.Machine$double.eps*sum(abs(c))+(degree+4)*2^-1074
    },numeric(1))
    amplitudes[[fun]]<-colSums(abs(coefficients))*(1+4*nrow(coefficients)*.Machine$double.eps)
  }
  list(functions=functions,errors=errors,amplitudes=amplitudes,approximation=approximation)
}

.model_nb_pass <- function(parent,request,storage) {
  v<-.model_link_predictor(parent,request);theta<-request$theta;y<-.model_response(parent)
  own<-parent$plan$columns[[1]]$site==v$site;kind<-request$kind
  if(!kind%in%c("score","information"))stop("Unknown negative-binomial pass",call.=FALSE)
  kinds<-if(kind=="score")c("mean","softplus") else c("mean","information")
  three<-length(v$sites)==3L
  z<-if(three).model_row3_links(parent,request,v,kinds) else .model_link_factors(parent,request,v,kinds)
  f<-if(three)lapply(z$factors,function(f)lapply(seq_len(ncol(f$value)),function(j)f$value[,j])) else z$functions
  for(fun in kinds)f[[paste0(fun,"Y")]]<-lapply(f[[fun]],function(value)value*if(own)y+theta else 1)
  local<-function(value)list(v$weight*if(own)value else 1)
  if(kind=="score") {
    f$gamma<-local(lgamma(y+theta)-lgamma(theta)-lgamma(y+1))
    f$digamma<-local(digamma(theta)-digamma(y+theta))
    f$saturated<-local((y+theta)*log1p(y/theta)-ifelse(y==0,0,y*log(y/theta))-lgamma(y+theta)+lgamma(theta)+lgamma(y+1))
    # y times the two local offset components; coefficients are handled by XY.
    eta0<-.model_predictor(parent,rep(0,length(v$cols)))$eta
    f$offset1<-list(v$weight*y*if(v$site==v$sites[1])eta0 else 1)
    f$offset2<-list(v$weight*y*if(v$site==v$sites[2])eta0 else 1)
    if(three)f$offset3<-list(v$weight*y*if(v$site==v$sites[3])eta0 else 1)
    outputs<-c(list(list(fun="softplusY",indices=integer())),
      lapply(seq_along(v$cols),function(i)list(fun="meanY",indices=i)),
      lapply(c("softplus","meanY","gamma","digamma","offset1","offset2","saturated"),function(fun)list(fun=fun,indices=integer())))
    if(three)outputs[[length(outputs)-1L]]$fun<-c("offset2","offset3")
  } else {
    f$trigamma<-local(trigamma(theta)-trigamma(y+theta))
    pairs<-unlist(lapply(seq_along(v$cols),function(i)lapply(seq_len(i),function(j)c(i,j))),recursive=FALSE)
    outputs<-c(lapply(pairs,function(ij)list(fun="informationY",indices=ij)),
      lapply(pairs,function(ij)list(fun="mean",indices=ij)),
      lapply(seq_along(v$cols),function(i)list(fun="mean",indices=i)),
      lapply(seq_along(v$cols),function(i)list(fun="informationY",indices=i)),
      lapply(c("informationY","mean","trigamma"),function(fun)list(fun=fun,indices=integer())))
  }
  f<-f[unique(unlist(lapply(outputs,`[[`,"fun")))]
  if(three) {
    response<-parent$plan$columns[[1]]$site
    if(is.null(parent$plan$weight)||parent$plan$weight$site==response)
      z$local_owners<-setNames(as.list(rep(response,4L)),c("gamma","digamma","trigamma","saturated"))
    if(kind=="score"&&!is.null(parent$plan$offsets))for(s in seq_along(v$sites)) {
      if(!any(vapply(parent$plan$offsets,function(e)e$site==v$sites[s],logical(1)))) {
        fun<-paste0("offset",s);f[[fun]]<-list(rep(if(v$site==v$sites[1L])0 else 1,parent$n))
        z$local_owners[[fun]]<-v$sites[1L]
      }
    }
    z$aliases<-setNames(lapply(v$sites,function(site)setNames(as.list(kinds),paste0(kinds,"Y"))),v$sites)
    z$aliases[[parent$plan$columns[[1]]$site]]<-list()
    for(fun in names(f)) {
      base<-sub("Y$","",fun)
      if(base%in%kinds) {
        z$series[[fun]]<-z$series[[base]]
        factor<-z$factors[[base]];factor$value<-do.call(cbind,f[[fun]])
        # The client scales link error by the response/weight moment bound.
        # Include the additional local multiplier rounding in that base error.
        if(endsWith(fun,"Y")) {
          factor$error<-factor$error+4*.Machine$double.eps*(factor$amplitude+factor$error)
          z$factors[[base]]$error<-factor$error
        }
        z$factors[[fun]]<-factor
      } else {
        z$series[[fun]]<-list(rank=c(1L,1L));z$factors[[fun]]<-.model_row3_local(f[[fun]][[1L]])
      }
    }
    return(.model_row3_pass(parent,request,storage,v,kinds,outputs,prepared=z))
  }
  .model_factor_pass(parent,request,storage,v,f,outputs,z$errors,z$amplitudes,z$approximation)
}
