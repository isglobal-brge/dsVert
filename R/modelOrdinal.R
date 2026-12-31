.model_ordinal_predictor <- function(parent,request,j) {
  cuts<-as.numeric(unlist(request$cutpoints));k<-length(parent$plan$levels)-1L
  if(length(cuts)!=k||any(!is.finite(cuts))||any(diff(cuts)<=0)||j<1L||j>k)
    stop("Ordinal cutpoints must be finite and increasing",call.=FALSE)
  beta<-as.numeric(unlist(request$coefficients))
  if(!length(beta)||beta[1L]!=0)stop("The ordinal location is represented by its cutpoints",call.=FALSE)
  v<-.model_predictor(parent,beta);v$eta<- -v$eta
  if(v$site==if(length(v$sites)==3L)parent$plan$columns[[1]]$site else v$sites[1L]) {
    v$eta<-v$eta+cuts[j]
    v$error<-v$error+4*.Machine$double.eps*(abs(cuts[j])+max(abs(v$eta)))
  }
  bound<-max(abs(v$eta))+v$error
  v$radius<-if(bound==0)0 else 2^ceiling(log2(bound));if(v$radius<bound)v$radius<-2*v$radius
  v
}

.model_ordinal_bands <- function(parent,request) {
  v<-lapply(seq_len(length(parent$plan$levels)-1L),function(j).model_ordinal_predictor(parent,request,j))
  list(radius=lapply(v,`[[`,"radius"),predictor_error=lapply(v,`[[`,"error"),design_radius=parent$design_radius)
}

.model_ordinal_cache <- function(parent,radius) {
  if(is.null(parent$ordinal_cache))parent$ordinal_cache<-list()
  key<-paste(unlist(radius),collapse="/")
  if(is.null(parent$ordinal_cache[[key]]))parent$ordinal_cache[[key]]<-new.env(parent=emptyenv())
  parent$series_cache<-parent$ordinal_cache[[key]]
}

.model_ordinal_series <- function(parent,request) {
  kinds<-.model_score_functions(request$kind);out<-list()
  if(length(parent$plan$keys)==3L) {
    radius<-as.numeric(unlist(request$radius[[1L]]))
    if(length(radius)!=3L||!all(vapply(request$radius,function(r)identical(as.numeric(unlist(r)),radius),logical(1))))
      stop("Three-owner ordinal passes need one rectangle for every cutpoint",call.=FALSE)
    if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
    for(fun in kinds) {
      z<-.model_series3_propose(radius,fun,as.numeric(request$tolerance),parent$series_cache)
      for(j in seq_len(length(parent$plan$levels)-1L))out[[paste0(fun,j)]]<-z
    }
    return(list(series=out))
  }
  for(j in seq_len(length(parent$plan$levels)-1L)) {
    v<-.model_ordinal_predictor(parent,request,j);radius<-as.numeric(unlist(request$radius[[j]]))
    if(length(radius)!=2L||any(!is.finite(radius))||radius[match(v$site,v$sites)]<v$radius)
      stop("The approximation rectangle does not contain the ordinal predictor",call.=FALSE)
    .model_ordinal_cache(parent,radius)
    for(fun in kinds) {
      z<-.model_logistic_series(radius,fun,as.numeric(request$tolerance),cache=parent$series_cache)
      out[[paste0(fun,j)]]<-list(a=lapply(seq_len(z$rank),function(k)as.list(z$a[,k])),
        b=lapply(seq_len(z$rank),function(k)as.list(z$b[,k])),error=z$error)
    }
  }
  list(series=out)
}

.model_ordinal_pass <- function(parent,request,storage) {
  if(length(parent$plan$keys)==3L)return(.model_ordinal_three(parent,request,storage))
  k<-length(parent$plan$levels)-1L;kind<-request$kind
  if(!kind%in%c("constants","gradient","objective","score","information"))stop("Unknown ordinal pass",call.=FALSE)
  size<-length(parent$plan$columns)
  v<-.model_predictor(parent,if(kind=="constants")rep(0,size) else request$coefficients)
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
    kinds<-.model_score_functions(kind)
    for(j in seq_len(k)) {
      .model_ordinal_cache(parent,request$radius[[j]])
      request_j<-request;request_j$radius<-request$radius[[j]]
      request_j$series<-setNames(lapply(kinds,function(fun)request$series[[paste0(fun,j)]]),kinds)
      predictor<-.model_ordinal_predictor(parent,request,j)
      z<-.model_link_factors(parent,request_j,predictor,kinds)
      active<-if(own)as.numeric(y==j|y==j+1L) else rep(1,parent$n)
      for(fun in kinds) {
        label<-paste0(fun,j)
        functions[[label]]<-lapply(z$functions[[fun]],function(value)value*active)
        errors[[label]]<-z$errors[[fun]];amplitudes[[label]]<-z$amplitudes[[fun]];approximation[label]<-z$approximation[fun]
      }
    }
    if(kind%in%c("gradient","score"))for(j in seq_len(k))for(i in seq_len(size))add(paste0("mean",j),i)
    if(kind%in%c("objective","score"))for(j in seq_len(k))add(paste0("softplus",j))
    if(kind=="information") {
      functions$joint_information<-unlist(functions[paste0("information",seq_len(k))],recursive=FALSE)
      attr(functions,"aliases")<-list(joint_information=unlist(lapply(seq_len(k),function(j)
        lapply(seq_along(functions[[paste0("information",j)]]),function(rank)list(paste0("information",j),rank))),recursive=FALSE))
      slopes<-if(size>1L)seq.int(2L,size) else integer()
      for(i in seq_along(slopes))for(j in seq_len(i))add("joint_information",c(slopes[i],slopes[j]))
      for(j in seq_len(k))for(i in seq_len(size))add(paste0("information",j),i)
    }
  }
  .model_factor_pass(parent,request,storage,v,functions,outputs,errors,amplitudes,approximation)
}
