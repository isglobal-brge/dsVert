# Complete-cohort linear-factor passes. Every factor is derived locally from
# the admitted model; the relay supplies only coefficients and protocol packets.
.model_chain_pass <- function(parent,request,storage) {
  kind<-request$kind
  if(!kind%in%c("constants","score","information"))stop("Unknown chain model pass",call.=FALSE)
  v<-.model_predictor(parent,request$coefficients);sites<-v$sites;site<-v$site;cols<-v$cols
  groups<-list()
  add<-function(last,pre,index,output,constant=NULL) {
    label<-paste(last,paste(pre,collapse=","),constant,sep="/")
    g<-groups[[label]]
    if(is.null(g))g<-list(last=last,pre=pre,indices=list(),outputs=integer(),constant=constant)
    g$indices[[length(g$indices)+1L]]<-index;g$outputs<-c(g$outputs,output);groups[[label]]<<-g
  }
  response<-parent$plan$columns[[1]]
  if(kind=="constants")for(k in seq_len(length(sites)+3L))add(response$site,integer(),integer(),k,k)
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
  if(kind=="constants"&&response$site==site)for(f in response$factors)
    y<-y*parent$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
  factor<-function(g,rows,index=integer()) {
    if(kind=="constants") {
      k<-g$constant
      z<-if(k==1L) {if(response$site==site)ifelse(y[rows]==0,0,y[rows]*log(y[rows])) else rep(1,length(rows))} else if(k==2L) {if(response$site==site)lgamma(y[rows]+1) else rep(1,length(rows))} else if(k<=length(sites)+2L) y[rows]*if(site==sites[k-2L])v$eta[rows] else 1
        else exp(v$eta[rows])
    } else {
      z<-exp(v$eta[rows])
      own<-c(g$pre,index)
      for(i in own)if(cols[[i]]$site==site)z<-z*v$x[[i]][rows]
    }
    z<-z*v$weight[rows]
    if(any(!is.finite(z)))stop("A chain factor exceeds numerical range",call.=FALSE)
    z
  }
  scales<-vapply(tiled,function(g) {
    maximum<-0
    for(start in seq.int(1L,parent$n,by=8192L)) {
      rows<-seq.int(start,min(start+8191L,parent$n))
      indices<-if(g$last==site)g$indices else list(integer())
      for(index in indices)maximum<-max(maximum,max(abs(factor(g,rows,index))))
    }
    z<-if(maximum==0)1 else 2^ceiling(log2(maximum));if(z<maximum)z<-2*z
    if(!is.finite(z))stop("A chain normalization exceeds numerical range",call.=FALSE)
    z
  },numeric(1))
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-parent$n;state$alignment<-parent$alignment
  state$plan<-parent$plan;state$plan$pass<-request;state$plan$pass$parent<-parent$id
  state$site<-site;state$chain_groups<-tiled;state$chain_scales<-scales;state$chain_factor<-factor
  state$chain_n<-vector("list",length(tiled));state$chain_jobs<-character();state$chain_count<-integer(length(tiled));state$chain_stage<-integer(length(tiled))
  .dsvert_guard_matrix_release(state$n,state$plan$parameters)
  storage$.models[[state$id]]<-state
  local_constants<-NULL
  if(kind=="constants"&&is.null(parent$plan$weight))local_constants<-if(response$site==site)
    c(sum(ifelse(y==0,0,y*log(y))),sum(lgamma(y+1))) else c(0,0)
  list(local_constants=as.list(local_constants),has_offsets=any(unlist(parent$roles)=="offset"),groups=lapply(tiled,function(g)list(route=as.list(g$route),outputs=as.list(g$outputs))),scales=as.list(scales))
}

.model_chain_action <- function(state,action,value,number) {
  raw<-identical(action,"put-raw")
  request<-if(raw)list(group=state$chain_current,value=value) else .vert_decode(value)
  if(raw)action<-"put"
  group<-as.integer(request$group)
  if(length(group)!=1L||is.na(group)||group<1L||group>length(state$chain_groups))stop("Unknown model chain",call.=FALSE)
  g<-state$chain_groups[[group]];job<-paste0(state$id,"-chain-",group)
  native<-list(Action=action,Session=state$plan$session,Job=job,Number=number,
    Peer=request$peer%||%"",Message=request$message%||%"")
  if(action=="begin") {
    state$chain_current<-group
    settings<-.dsvert_disclosure_settings();fraction<-as.integer(request$fraction)
    if(length(fraction)!=1L||is.na(fraction)||fraction<0L)stop("Invalid chain precision",call.=FALSE)
    native$Spec<-list(Name=job,Alignment=state$alignment,Model=.model_encode(state$plan),
      Route=unname(state$plan$keys[g$route]),Factors=as.list(rep("factor",length(g$route))),
      Totals=as.list(paste0("total",g$outputs)),Rows=state$n,Fraction=fraction,
      Maximum=as.character(openssl::bignum("2")^fraction))
    native$Admission<-list(Rows=state$n,Columns=state$plan$parameters,Subset=settings$nfilter.subset,
      Tab=settings$nfilter.tab,GLM=settings$nfilter.glm,
      Variables=as.list(setNames(rep(TRUE,1L+length(g$outputs)),c("factor",paste0("total",g$outputs)))))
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
