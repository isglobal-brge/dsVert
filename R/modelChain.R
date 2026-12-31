# Complete-cohort linear-factor passes. Every factor is derived locally from
# the admitted model; the relay supplies only coefficients and protocol packets.
.model_chain_pass <- function(parent,request,storage) {
  kind<-request$kind
  if(!kind%in%c("constants","score","information","residual"))stop("Unknown chain model pass",call.=FALSE)
  v<-.model_predictor(parent,request$coefficients);sites<-v$sites;site<-v$site;cols<-v$cols
  terms<-if(is.null(parent$plan$ipw))1L else length(parent$ipw_factors)
  rows_total<-parent$n*terms
  # A private cohort: every owner multiplies its own eligibility into every factor.
  private<-.model_private_cohort(parent)
  groups<-list()
  add<-function(last,pre,index,output,constant=NULL) {
    label<-paste(last,paste(pre,collapse=","),constant,sep="/")
    g<-groups[[label]]
    if(is.null(g))g<-list(last=last,pre=pre,indices=list(),outputs=integer(),constant=constant)
    g$indices[[length(g$indices)+1L]]<-index;g$outputs<-c(g$outputs,output);groups[[label]]<<-g
  }
  response<-parent$plan$columns[[1]]
  if(kind=="constants")for(k in seq_len(length(sites)+if(parent$family=="binomial")0L else 3L))add(response$site,integer(),integer(),k,k)
  else if(kind=="residual")for(k in 1:2)add(response$site,integer(),integer(),k,k)
  else {
    indices<-if(kind=="score")c(list(integer()),lapply(seq_along(cols),identity)) else
      unlist(lapply(seq_along(cols),function(i)lapply(seq_len(i),function(j)c(i,j))),recursive=FALSE)
    for(k in seq_along(indices)) {
      index<-indices[[k]]
      last<-if(length(index))cols[[tail(index,1)]]$site else sites[1]
      pre<-index[vapply(cols[index],function(col)col$site!=last,logical(1))]
      local<-index[vapply(cols[index],function(col)col$site==last,logical(1))]
      add(last,pre,local,k)
    }
  }
  tiled<-list()
  for(g in groups)for(start in seq.int(1L,length(g$outputs),by=8L)) {
    keep<-seq.int(start,min(start+7L,length(g$outputs)));tile<-g
    tile$outputs<-g$outputs[keep];tile$indices<-g$indices[keep]
    tile$route<-c(setdiff(sites,g$last),g$last);tiled[[length(tiled)+1L]]<-tile
  }
  y<-rep(1,parent$n)
  if(kind%in%c("constants","residual")&&response$site==site)for(f in response$factors)
    y<-y*parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
  factor<-function(g,rows,index=integer()) {
    term<-(rows-1)%/%parent$n+1L;rows<-(rows-1)%%parent$n+1L
    if(kind=="constants"&&parent$family=="binomial") {
      z<-y[rows]*if(site==sites[g$constant])v$eta[rows] else 1
    } else if(kind=="residual") {
      z<-if(g$constant==1L)exp(v$eta[rows])*y[rows] else exp(2*v$eta[rows])
    } else if(kind=="constants") {
      k<-g$constant
      z<-if(k==1L) {if(response$site==site)ifelse(y[rows]==0,0,y[rows]*log(y[rows])) else rep(1,length(rows))} else if(k==2L) {if(response$site==site)lgamma(y[rows]+1) else rep(1,length(rows))} else if(k<=length(sites)+2L) y[rows]*if(site==sites[k-2L])v$eta[rows] else 1
        else exp(v$eta[rows])
    } else {
      z<-exp(v$eta[rows])
      own<-c(g$pre,index)
      for(i in own)if(cols[[i]]$site==site)z<-z*v$x[[i]][rows]
    }
    z<-z*v$weight[rows]
    if(!is.null(parent$plan$ipw))for(j in seq_len(terms)) {
      selected<-term==j;z[selected]<-z[selected]*parent$ipw_factors[[j]][rows[selected]]
    }
    if(private)z<-z*parent$mask[rows]
    if(any(!is.finite(z)))stop("A chain factor exceeds numerical range",call.=FALSE)
    z
  }
  scales<-vapply(tiled,function(g) {
    maximum<-0
    for(start in seq.int(1L,rows_total,by=8192L)) {
      rows<-seq.int(start,min(start+8191L,rows_total))
      indices<-if(g$last==site)g$indices else list(integer())
      for(index in indices)maximum<-max(maximum,max(abs(factor(g,rows,index))))
    }
    z<-if(maximum==0)1 else 2^ceiling(log2(maximum));if(z<maximum)z<-2*z
    if(!is.finite(z))stop("A chain normalization exceeds numerical range",call.=FALSE)
    z
  },numeric(1))
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-rows_total;state$alignment<-parent$alignment
  state$plan<-parent$plan;state$plan$pass<-request;state$plan$pass$parent<-parent$id
  state$site<-site;state$chain_groups<-tiled;state$chain_scales<-scales;state$chain_factor<-factor
  state$chain_n<-vector("list",length(tiled));state$chain_jobs<-character();state$chain_count<-integer(length(tiled));state$chain_stage<-integer(length(tiled))
  .model_inherit_admission(parent,state)
  .dsvert_guard_matrix_release(if(is.null(state$eligible))parent$n else state$eligible,state$plan$parameters)
  storage$.models[[state$id]]<-state
  local_constants<-local_constant_errors<-NULL
  if(kind=="constants"&&parent$family=="poisson"&&is.null(parent$plan$weight)&&is.null(parent$plan$ipw)&&!private) {
    constants<-if(response$site==site).Call("dsvert_poisson_constants",as.numeric(y),
      as.integer(max(128,request$precision %||% 128)),PACKAGE="dsVert") else list(c(0,0),c(0,0))
    local_constants<-vapply(constants,`[`,numeric(1),1L)
    local_constant_errors<-vapply(constants,`[`,numeric(1),2L)
  }
  list(rows=rows_total,local_constants=as.list(local_constants),local_constant_errors=as.list(local_constant_errors),has_offsets=any(unlist(parent$roles)=="offset"),groups=lapply(tiled,function(g)list(route=as.list(g$route),outputs=as.list(g$outputs))),scales=as.list(scales))
}

.model_chain_action <- function(state,action,value,number,frame_name=NULL) {
  final<-endsWith(action,"-last")
  if(final) {
    action<-sub("-last$","",action)
    if(!action%in%c("confirm","accept-keys","receive","share","ack"))stop("Invalid final chain fragment",call.=FALSE)
  }
  raw<-identical(action,"put-raw")
  request<-if(final) {
    sites<-names(state$plan$keys)
    if(length(number)!=1L||is.na(number)||number<1L||number>length(sites)||sites[number]==state$site)
      stop("Invalid chain fragment sender",call.=FALSE)
    list(group=state$chain_current,peer=state$plan$keys[[sites[number]]],message=value)
  } else if(raw)list(group=state$chain_current,value=value) else .vert_decode(value)
  if(raw)action<-"put"
  group<-as.integer(request$group)
  if(length(group)!=1L||is.na(group)||group<1L||group>length(state$chain_groups))stop("Unknown model chain",call.=FALSE)
  g<-state$chain_groups[[group]];job<-paste0(state$id,"-chain-",group)
  native<-list(Action=action,Session=state$plan$session,Job=job,Number=number,
    Peer=request$peer%||%"",Message=request$message%||%"")
  if(action=="begin") {
    state$chain_current<-group
    native$Block<-if(is.character(frame_name)&&startsWith(frame_name,"DSLiteEnv_"))8388608L else 131072L
    settings<-.dsvert_disclosure_settings();fraction<-as.integer(request$fraction)
    if(length(fraction)!=1L||is.na(fraction)||fraction<0L)stop("Invalid chain precision",call.=FALSE)
    native$Spec<-list(Name=job,Alignment=state$alignment,Model=.model_encode(state$plan),
      Route=unname(state$plan$keys[g$route]),Factors=as.list(rep("factor",length(g$route))),
      Totals=as.list(paste0("total",g$outputs)),Rows=state$n,Fraction=fraction,
      Maximum=as.character(openssl::bignum("2")^fraction))
    native$Admission<-list(Rows=state$n,Columns=state$plan$parameters,Subset=settings$nfilter.subset,
      Tab=settings$nfilter.tab,GLM=settings$nfilter.glm,
      Variables=as.list(setNames(rep(TRUE,1L+length(g$outputs)),c("factor",paste0("total",g$outputs)))))
    if(length(state$plan$keys)>2L&&isTRUE(state$admitted)) {
      native$Spec$Root<-state$root
      native$Admission$Grant<-state$grant;native$Admission$Eligible<-state$eligible
    }
    state$chain_jobs<-unique(c(state$chain_jobs,job))
  }
  if(action%in%c("upload","accumulate")) {
    block<-state$chain_count[group];n<-state$chain_n[[group]]
    rows<-seq.int(block*n+1L,min((block+1L)*n,state$n))
    if(action=="upload")native$Values<-state$chain_factor(g,rows)/state$chain_scales[group]
    else native$Weights<-lapply(g$indices,function(index)state$chain_factor(g,rows,index)/state$chain_scales[group])
    state$chain_count[group]<-block+1L
  }
  if(action=="put")native$Value<-request$value
  if(action=="checked")native$Valid<-isTRUE(request$valid)
  if(!action%in%c("begin","confirm","keys","accept-keys","upload","receive","release","share","checked","ack","accumulate","next-block","put","get"))
    stop("Unknown chain model operation",call.=FALSE)
  out<-.callMpcTool("chain",native,simplify_output=FALSE)
  if(action=="begin")state$chain_n[[group]]<-out$n
  out
}

# Complete-cohort products across three or more owners on the keyed chain.
# Every layout total is a sum over aligned rows of one local factor per owner.
# Totals held by a single owner are released as local sums (as the plain Gram
# releases local blocks); the others run through every owner, as the Poisson
# chain does, grouped by the factors of all but the last active owner.
.model_chain_products <- function(state) {
  state$generic<-TRUE;state$layout<-.model_product_layout(state$plan)
  sites<-names(state$plan$keys);site<-state$site
  # A private cohort (N below the aligned rows, known to every owner after
  # admission): no total is local, every owner multiplies in its eligibility.
  private<-.model_private_cohort(state)
  if(private&&!is.null(state$plan$weight)) {
    w<-state$plan$weight
    parts<-setNames(lapply(sites,function(s)list(id="logweights",factors=list(),coef=1,logweight=w$site==s)),sites)
    state$layout[[length(state$layout)+1L]]<-list(name="logweights#1",parts=parts)
  }
  value<-function(part,rows) {
    v<-rep(as.numeric(part$coef),length(rows))
    for(f in part$factors)if(identical(f$site,site)) {
      b<-state$expressions[[f$id]][[if(f$code==1)"one" else "two"]]
      if(is.null(b)||f$column<1||f$column>ncol(b))stop("Invalid local product column",call.=FALSE)
      v<-v*b[rows,f$column]
    }
    if(isTRUE(part$logweight)) {
      w<-state$expressions[[state$plan$weight$id]]$one[rows,1];v<-ifelse(state$mask[rows],log(w),0)
    }
    if(private)v<-v*state$mask[rows]
    if(any(!is.finite(v)))stop("A model product exceeds numerical range",call.=FALSE)
    v
  }
  trivial<-function(part)!private&&!length(part$factors)&&isTRUE(all.equal(as.numeric(part$coef),1))
  # The last owner applies one weight per total, so it is the active owner with
  # the most distinct factors: fewer chains, each with more totals.
  variety<-vapply(sites,function(s)length(unique(vapply(state$layout,function(t)t$parts[[s]]$id,character(1)))),integer(1))
  groups<-list();locals<-list()
  for(e in seq_along(state$layout)) {
    t<-state$layout[[e]];active<-sites[!vapply(sites,function(s)trivial(t$parts[[s]]),logical(1))]
    if(length(active)<=1L) {
      owner<-if(length(active))active else sites[1]
      if(owner==site) {
        part<-t$parts[[site]]
        factors<-c(list(rep(as.numeric(part$coef),state$n)),lapply(part$factors,function(f)
          as.numeric(state$expressions[[f$id]][[if(f$code==1)"one" else "two"]][,f$column])))
        if(isTRUE(part$logweight))factors<-list(value(part,seq_len(state$n)))
        locals[[t$name]]<-as.list(.Call("dsvert_sum_products",factors,PACKAGE="dsVert"))
      }
      next
    }
    last<-active[order(-variety[active],-match(active,sites))[1]];pre<-setdiff(sites,last)
    label<-paste(c(last,vapply(pre,function(s)t$parts[[s]]$id,character(1))),collapse="|")
    g<-groups[[label]]
    if(is.null(g))g<-list(route=c(pre,last),last=last,parts=setNames(lapply(pre,function(s)t$parts[[s]]),pre),names=character(),weights=list())
    g$names<-c(g$names,t$name);g$weights[[length(g$weights)+1L]]<-t$parts[[last]];groups[[label]]<-g
  }
  tiled<-list()
  for(g in groups)for(start in seq.int(1L,length(g$names),by=8L)) {
    keep<-seq.int(start,min(start+7L,length(g$names)));tile<-g
    tile$names<-g$names[keep];tile$weights<-g$weights[keep];tile$indices<-as.list(seq_along(keep))
    tile$outputs<-length(tiled)*8L+seq_along(keep);tiled[[length(tiled)+1L]]<-tile
  }
  factor<-function(g,rows,index=NULL) {
    if(site==g$last)return(if(is.null(index))rep(1,length(rows)) else value(g$weights[[index]],rows))
    value(g$parts[[site]],rows)
  }
  scales<-vapply(tiled,function(g) {
    top<-0
    for(start in seq.int(1L,state$n,by=8192L)) {
      rows<-seq.int(start,min(start+8191L,state$n))
      for(index in if(site==g$last)g$indices else list(NULL))top<-max(top,abs(factor(g,rows,index)))
    }
    z<-if(top==0)1 else 2^ceiling(log2(top));if(z<top)z<-2*z
    if(!is.finite(z))stop("A chain normalization exceeds numerical range",call.=FALSE)
    z
  },numeric(1))
  # The disclosure guard sees every distinct local product factor, as in the two-owner producer.
  raw<-list()
  for(t in state$layout){part<-t$parts[[site]];if(!part$id%in%names(raw))raw[[part$id]]<-value(part,seq_len(state$n))}
  .model_guard_products(state,raw)
  .dsvert_guard_matrix_release(if(private)state$eligible else state$n,state$plan$parameters)
  .model_guard_leverage(state)
  state$chain_groups<-tiled;state$chain_scales<-scales;state$chain_factor<-factor
  network_names<-unlist(lapply(tiled,`[[`,"names"),use.names=FALSE)
  state$row_moment_layout<-Filter(function(t)t$name%in%network_names,state$layout)
  moment_columns<-c(state$plan$columns,if(!is.null(state$plan$ipw))
    (state$plan$ipw$bound_columns %||% state$plan$ipw$columns)[-1L])
  row_moments<-length(sites)==3L&&identical(state$family,"binomial")&&
    identical(state$plan$mode,"score-gram")&&!is.null(state$plan$ipw)&&is.null(state$plan$weight)&&
    all(vapply(moment_columns,function(col)col$site%in%sites&&is.null(col$components)&&length(col$factors)<=1L,logical(1)))
  if(row_moments)state$row_moment_columns<-moment_columns
  state$chain_n<-vector("list",length(tiled));state$chain_jobs<-character();state$chain_count<-integer(length(tiled))
  state$chain_stage<-integer(length(tiled))
  state$done<-which(vapply(.model_pairs(state$plan$keys),function(pair)site%in%pair,logical(1)))
  list(chain=lapply(tiled,function(g)list(route=as.list(g$route),outputs=as.list(g$outputs),names=as.list(g$names))),
    scales=as.list(scales),local_totals=locals,
    moment_names=if(row_moments)
      as.list(unique(sub("#.*$","",vapply(state$row_moment_layout,`[[`,character(1),"name")))) else NULL)
}

# The already-admitted moment layout can share its repeated local factors on
# the existing three-owner row graph. Combine only terms of the same requested
# moment; no additional statistic or component is released.
.model_row3_moments <- function(parent,request,storage) {
  sites<-names(parent$plan$keys);site<-parent$site;cols<-parent$row_moment_columns
  if(length(sites)!=3L||!identical(parent$family,"binomial")||
     !identical(parent$plan$mode,"score-gram")||!length(cols))stop("This model has no row moment plan",call.=FALSE)
  required<-which(vapply(.model_pairs(parent$plan$keys),function(pair)site%in%pair,logical(1)))
  if(!setequal(parent$done,required))stop("Finish model admission before requesting moments",call.=FALSE)
  layout<-parent$row_moment_layout;names<-sub("#.*$","",vapply(layout,`[[`,character(1),"name"))
  labels<-unique(names);ids<-as.numeric(unlist(request$outputs))
  if(!length(ids)||any(!is.finite(ids)|ids!=floor(ids)|ids<1L|ids>length(labels))||anyDuplicated(ids))
    stop("Invalid moment output selection",call.=FALSE)
  ones<-rep(1,parent$n)
  x<-lapply(cols,function(col) {
    out<-ones
    for(f in col$factors)if(f$site==site)
      out<-out*parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
    out
  })
  weights<-if(is.null(parent$plan$ipw))list(ones) else parent$ipw_factors
  funs<-paste0("weight",seq_along(weights))
  z<-list(series=setNames(lapply(weights,function(w)list(rank=c(1L,1L))),funs),
    factors=setNames(lapply(weights,.model_row3_local),funs),
    approximation=setNames(rep(0,length(funs)),funs),predictor_error=setNames(rep(0,length(funs)),funs))
  outputs<-lapply(labels,function(label) {
    indices<-if(label=="mass")integer() else if(startsWith(label,"mean:"))as.integer(sub("mean:","",label)) else
      if(startsWith(label,"ipw:"))rep(length(parent$plan$columns)+as.integer(sub("ipw:","",label))-1L,2L) else
        as.integer(strsplit(label,":",fixed=TRUE)[[1]])
    terms<-as.integer(sub("^.*#","",vapply(layout[names==label],`[[`,character(1),"name")))
    if(anyNA(indices)||anyNA(terms)||any(indices<1L|indices>length(cols))||any(terms<1L|terms>length(funs)))
      stop("Invalid admitted moment layout",call.=FALSE)
    list(fun=funs[terms],indices=indices)
  })
  v<-list(sites=sites,site=site,cols=cols,x=x)
  .model_row3_pass(parent,request,storage,v,funs,outputs,prepared=z)
}

.model_private_cohort <- function(state)
  !is.null(state$mask)&&isTRUE(state$admitted)&&!is.null(state$eligible)&&state$eligible<state$n

# Totals of products of one local factor per owner, each output named at every
# owner by the content of its factor there (an empty name is a factor of one).
# Joint outputs run through every owner (each multiplying in its eligibility).
# Complete-cohort local outputs use exact accumulation of the already evaluated
# binary64 factors. This bounds summation, independently of function evaluation.
.model_chain_outputs <- function(parent,request,storage,outputs,local=FALSE) {
  .validate_session_id(request$model)
  if(!is.null(storage$.models[[request$model]]))stop("Use a fresh score pass",call.=FALSE)
  sites<-names(parent$plan$keys);site<-parent$site;private<-.model_private_cohort(parent)
  variety<-vapply(sites,function(s)length(unique(vapply(outputs,function(o)o$ids[[s]],character(1)))),integer(1))
  groups<-list();locals<-list()
  for(k in seq_along(outputs)) {
    ids<-outputs[[k]]$ids;active<-sites[nzchar(ids[sites])]
    if(!length(active))active<-sites[1]
    if(isTRUE(local)&&!private&&length(active)==1L) {
      if(active==site)locals[[as.character(k)]]<-as.list(.Call("dsvert_sum_products",list(as.numeric(outputs[[k]]$value)),PACKAGE="dsVert"))
      next
    }
    last<-active[order(-variety[active],-match(active,sites))[1]];pre<-setdiff(sites,last)
    label<-paste(c(last,ids[pre]),collapse="|")
    g<-groups[[label]]
    if(is.null(g))g<-list(route=c(pre,last),last=last,members=integer())
    g$members<-c(g$members,k);groups[[label]]<-g
  }
  tiled<-list()
  for(g in groups)for(start in seq.int(1L,length(g$members),by=8L)) {
    keep<-g$members[seq.int(start,min(start+7L,length(g$members)))]
    tiled[[length(tiled)+1L]]<-list(route=g$route,last=g$last,members=keep,indices=as.list(seq_along(keep)),outputs=keep)
  }
  value<-function(k,rows) {
    z<-outputs[[k]]$value[rows];if(private)z<-z*parent$mask[rows]
    if(any(!is.finite(z)))stop("A chain factor exceeds numerical range",call.=FALSE)
    z
  }
  # Members of a group share this owner's factor unless it evaluates them.
  factor<-function(g,rows,index=NULL)if(site==g$last)(if(is.null(index))rep(1,length(rows)) else value(g$members[[index]],rows)) else value(g$members[[1]],rows)
  scales<-vapply(tiled,function(g) {
    top<-0
    for(start in seq.int(1L,parent$n,by=8192L)) {
      rows<-seq.int(start,min(start+8191L,parent$n))
      for(index in if(site==g$last)g$indices else list(NULL))top<-max(top,abs(factor(g,rows,index)))
    }
    z<-if(top==0)1 else 2^ceiling(log2(top));if(z<top)z<-2*z
    if(!is.finite(z))stop("A chain normalization exceeds numerical range",call.=FALSE)
    z
  },numeric(1))
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-parent$n;state$alignment<-parent$alignment
  state$plan<-parent$plan;state$plan$pass<-request;state$plan$pass$parent<-parent$id
  state$site<-site;state$chain_groups<-tiled;state$chain_scales<-scales;state$chain_factor<-factor
  state$chain_n<-vector("list",length(tiled));state$chain_jobs<-character();state$chain_count<-integer(length(tiled));state$chain_stage<-integer(length(tiled))
  .model_inherit_admission(parent,state)
  .dsvert_guard_matrix_release(if(private)state$eligible else state$n,state$plan$parameters)
  if(length(locals)) {
    counts<-c(unlist(lapply(parent$private_counts,function(z)z[-1])),parent$category_counts,parent$derived_counts)
    if(any(counts>0&counts<.dsvert_disclosure_settings()$nfilter.tab))stop("Model refused: nfilter.tab",call.=FALSE)
  }
  storage$.models[[state$id]]<-state
  list(groups=lapply(tiled,function(g)list(route=as.list(g$route),outputs=as.list(g$outputs))),scales=as.list(scales),local_totals=locals)
}
