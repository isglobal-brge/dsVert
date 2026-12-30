.model_ordinal_predictor <- function(parent,request,j) {
  cuts<-as.numeric(unlist(request$cutpoints));k<-length(parent$plan$levels)-1L
  if(length(cuts)!=k||any(!is.finite(cuts))||any(diff(cuts)<=0)||j<1L||j>k)
    stop("Ordinal cutpoints must be finite and increasing",call.=FALSE)
  beta<-as.numeric(unlist(request$coefficients))
  if(!length(beta)||beta[1L]!=0)stop("The ordinal location is represented by its cutpoints",call.=FALSE)
  v<-.model_predictor(parent,beta);v$eta<- -v$eta
  if(length(v$sites)==3L) {
    # Redistribute only a public common location. A retains the deviations
    # between cutpoints; C receives their midpoint. The other owners'
    # factors remain shared across cutpoints, and the complete predictor is
    # unchanged. Centering avoids charging A for both location and spread.
    center<-cuts[1L]/2+cuts[k]/2
    shift<-if(v$site==v$sites[1L])cuts[j]-center else if(v$site==v$sites[3L])center else 0
    v$eta<-v$eta+shift
    v$error<-v$error+8*.Machine$double.eps*(max(abs(cuts))+abs(center)+max(abs(v$eta)))+8*2^-1074
  } else if(v$site==v$sites[1L]) {
    v$eta<-v$eta+cuts[j]
    v$error<-v$error+4*.Machine$double.eps*(abs(cuts[j])+max(abs(v$eta)))
  }
  bound<-max(abs(v$eta))+v$error
  v$radius<-if(bound==0)0 else 2^ceiling(log2(bound));if(v$radius<bound)v$radius<-2*v$radius
  v
}

.model_ordinal_bands <- function(parent,request) {
  v<-lapply(seq_len(length(parent$plan$levels)-1L),function(j).model_ordinal_predictor(parent,request,j))
  radius<-lapply(v,`[[`,"radius")
  # One common rectangle covers every cutpoint shift at A and allows reuse of
  # the other owners' series and local factors. Only A's shift varies by cut.
  if(length(v[[1]]$sites)==3L)radius<-rep(list(max(unlist(radius))),length(radius))
  list(radius=radius,predictor_error=lapply(v,`[[`,"error"),design_radius=parent$design_radius)
}

.model_ordinal_cache <- function(parent,radius) {
  if(is.null(parent$ordinal_cache))parent$ordinal_cache<-list()
  key<-paste(unlist(radius),collapse="/")
  if(is.null(parent$ordinal_cache[[key]]))parent$ordinal_cache[[key]]<-new.env(parent=emptyenv())
  parent$series_cache<-parent$ordinal_cache[[key]]
}

.model_ordinal_series <- function(parent,request) {
  kinds<-.model_score_functions(request$kind);out<-list();made<-list()
  for(j in seq_len(length(parent$plan$levels)-1L)) {
    v<-.model_ordinal_predictor(parent,request,j);radius<-as.numeric(unlist(request$radius[[j]]))
    if(!length(radius)%in%c(2L,3L)||length(radius)!=length(v$sites)||any(!is.finite(radius))||radius[match(v$site,v$sites)]<v$radius)
      stop("The approximation rectangle does not contain the ordinal predictor",call.=FALSE)
    .model_ordinal_cache(parent,radius)
    for(fun in kinds) {
      if(length(v$sites)==3L) {
        key<-paste(c(fun,radius),collapse="/")
        if(is.null(made[[key]]))made[[key]]<-.model_series3_propose(radius,fun,as.numeric(request$tolerance),parent$series_cache)
        out[[paste0(fun,j)]]<-made[[key]]
        next
      }
      z<-.model_logistic_series(radius,fun,as.numeric(request$tolerance),cache=parent$series_cache)
      out[[paste0(fun,j)]]<-list(a=lapply(seq_len(z$rank),function(k)as.list(z$a[,k])),
        b=lapply(seq_len(z$rank),function(k)as.list(z$b[,k])),error=z$error)
    }
  }
  list(series=out)
}

.model_ordinal_pass <- function(parent,request,storage) {
  k<-length(parent$plan$levels)-1L;kind<-request$kind
  if(!kind%in%c("constants","gradient","gradient-sum","objective","score","information"))stop("Unknown ordinal pass",call.=FALSE)
  size<-length(parent$plan$columns)
  v<-.model_predictor(parent,if(kind=="constants")rep(0,size) else request$coefficients)
  three<-length(v$sites)==3L
  if(kind=="gradient-sum"&&!three)stop("Summed ordinal gradients require three owners",call.=FALSE)
  row3<-list(series=list(),factors=list(),approximation=numeric(),aliases=setNames(rep(list(list()),length(v$sites)),v$sites))
  y<-.model_response(parent);own<-parent$plan$columns[[1]]$site==v$site
  functions<-errors<-amplitudes<-list();approximation<-numeric();outputs<-list()
  add<-function(fun,indices=integer())outputs[[length(outputs)+1L]]<<-list(fun=fun,indices=indices)
  if(kind=="constants") {
    for(j in seq_len(k+1L)) {
      fun<-paste0("level",j);functions[[fun]]<-list(v$weight*if(own)as.numeric(y==j) else 1);add(fun)
    }
    upper<-if(own)as.numeric(y<=k) else rep(1,parent$n)
    functions$upper<-list(v$weight*upper)
    for(i in seq_len(size))add("upper",i)
    for(s in seq_along(v$sites)) {
      fun<-paste0("offset",s);functions[[fun]]<-list(v$weight*upper*if(v$site==v$sites[s])v$eta else 1);add(fun)
    }
  } else {
    kinds<-.model_score_functions(kind);shared<-list()
    for(j in seq_len(k)) {
      .model_ordinal_cache(parent,request$radius[[j]])
      request_j<-request;request_j$radius<-request$radius[[j]]
      request_j$series<-setNames(lapply(kinds,function(fun)request$series[[paste0(fun,j)]]),kinds)
      predictor<-.model_ordinal_predictor(parent,request,j)
      signature<-digest::digest(request_j[c("radius","series")],algo="sha256")
      reuse<-three&&v$site!=v$sites[1L]&&!is.null(shared[[signature]])
      z<-if(reuse)shared[[signature]] else if(three).model_row3_links(parent,request_j,predictor,kinds) else .model_link_factors(parent,request_j,predictor,kinds)
      if(three&&v$site!=v$sites[1L])shared[[signature]]<-z
      active<-if(own)as.numeric(y==j|y==j+1L) else rep(1,parent$n)
      for(fun in kinds) {
        label<-paste0(fun,j)
        if(three) {
          row3$series[[label]]<-z$series[[fun]]
          row3$factors[[label]]<-z$factors[[fun]]
          row3$factors[[label]]$value<-z$factors[[fun]]$value*active
          row3$approximation[label]<-z$approximation[fun]
          row3$predictor_error[label]<-z$predictor_error[fun]
          # Only A's predictor varies with the cutpoint; the adjacent-category
          # indicator changes factors only at the response owner.
          if(j>1L&&identical(request$radius[[j]],request$radius[[1L]])&&
             identical(request$series[[label]],request$series[[paste0(fun,1L)]]))
            for(site in setdiff(v$sites,c(v$sites[1L],parent$plan$columns[[1]]$site)))
              row3$aliases[[site]][[label]]<-paste0(fun,1L)
          next
        }
        functions[[label]]<-lapply(z$functions[[fun]],function(value)value*active)
        errors[[label]]<-z$errors[[fun]];amplitudes[[label]]<-z$amplitudes[[fun]];approximation[label]<-z$approximation[fun]
      }
    }
    if(kind%in%c("gradient","score"))for(j in seq_len(k))for(i in seq_len(size))add(paste0("mean",j),i)
    if(kind=="gradient-sum") {
      if(size>1L)for(i in seq.int(2L,size))add(paste0("mean",seq_len(k)),i)
      for(j in seq_len(k))add(paste0("mean",j),1L)
    }
    if(kind%in%c("objective","score"))for(j in seq_len(k))add(paste0("softplus",j))
    if(kind=="information") {
      functions$joint_information<-unlist(functions[paste0("information",seq_len(k))],recursive=FALSE)
      attr(functions,"aliases")<-list(joint_information=unlist(lapply(seq_len(k),function(j)
        lapply(seq_along(functions[[paste0("information",j)]]),function(rank)list(paste0("information",j),rank))),recursive=FALSE))
      slopes<-if(size>1L)seq.int(2L,size) else integer()
      for(i in seq_along(slopes))for(j in seq_len(i))add(if(three)paste0("information",seq_len(k)) else "joint_information",c(slopes[i],slopes[j]))
      for(j in seq_len(k))for(i in seq_len(size))add(paste0("information",j),i)
    }
  }
  if(three) {
    if(kind=="constants")for(fun in names(functions)) {
      row3$series[[fun]]<-list(rank=c(1L,1L));row3$factors[[fun]]<-.model_row3_local(functions[[fun]][[1L]])
    }
    response<-parent$plan$columns[[1]]$site
    if(kind=="constants"&&(is.null(parent$plan$weight)||parent$plan$weight$site==response)) {
      labels<-c(paste0("level",seq_len(k+1L)),"upper")
      row3$local_owners<-setNames(as.list(rep(response,length(labels))),labels)
    }
    if(kind=="constants"&&!is.null(parent$plan$offsets))for(s in seq_along(v$sites)) {
      if(!any(vapply(parent$plan$offsets,function(e)e$site==v$sites[s],logical(1)))) {
        fun<-paste0("offset",s);row3$factors[[fun]]<-.model_row3_local(rep(if(v$site==v$sites[1L])0 else 1,parent$n))
        row3$local_owners[[fun]]<-v$sites[1L]
      }
    }
    return(.model_row3_pass(parent,request,storage,v,names(row3$series),outputs,prepared=row3))
  }
  .model_factor_pass(parent,request,storage,v,functions,outputs,errors,amplitudes,approximation)
}
