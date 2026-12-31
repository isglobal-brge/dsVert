# The two-owner logistic row graph uses the same certified separable functions
# as the coefficient producer. All multiplying columns stay at their owner.
.model_row_pass <- function(parent,request,storage,v,functions,errors,amplitudes,approximation,outputs=NULL) {
  sites<-v$sites;site<-v$site;cols<-v$cols;kind<-request$kind
  if(length(sites)!=2L)stop("The protected-row producer requires two owners",call.=FALSE)
  for(fun in names(functions))if(!is.null(parent$mask))
    functions[[fun]]<-lapply(functions[[fun]],function(z){z[!parent$mask]<-0;z})
  inputs<-list();basis_ids<-character();input_map<-list()
  for(fun in names(functions))for(k in seq_along(functions[[fun]])) {
    coefficient<-unlist(request$series[[fun]]$b[[k]])
    last<-max(c(1L,which(coefficient!=0)))
    alias<-attr(functions,"aliases")[[fun]][[k]]
    id<-digest::digest(if(is.null(outputs))coefficient[seq_len(last)] else if(is.null(alias))list(fun,k) else alias,algo="sha256")
    index<-match(id,basis_ids)
    if(is.na(index)){inputs[[length(inputs)+1L]]<-list(fun=fun,rank=k);basis_ids<-c(basis_ids,id);index<-length(inputs)}
    input_map[[fun]]<-c(input_map[[fun]],index)
  }
  specification<-outputs;branches<-list();outputs<-list()
  branch<-function(fun,pre=integer()) {
    label<-paste(fun,paste(pre,collapse=","),sep="/")
    found<-which(vapply(branches,function(b)identical(b$label,label),logical(1)))
    if(length(found))return(found)
    indices<-input_map[[fun]]
    branches[[length(branches)+1L]]<<-list(label=label,fun=fun,pre=pre,inputs=indices,send=FALSE)
    length(branches)
  }
  indices<-if(!is.null(specification))lapply(specification,`[[`,"indices") else if(kind=="score")c(list(integer()),lapply(seq_along(cols),identity)) else
    unlist(lapply(seq_along(cols),function(i)lapply(seq_len(i),function(j)c(i,j))),recursive=FALSE)
  for(k in seq_along(indices)) {
    index<-indices[[k]]
    # The intercept needs no remote factor and shares the ordinary row.
    index<-index[vapply(cols[index],function(col)length(col$factors)>0L,logical(1))]
    fun<-if(!is.null(specification))specification[[k]]$fun else if(kind=="information")"information" else if(k==1L)"softplus" else "mean"
    remote<-index[vapply(cols[index],function(col)col$site==sites[2],logical(1))]
    owner<-if(length(remote))sites[2] else sites[1]
    pre<-if(owner==sites[2])setdiff(index,remote) else integer()
    b<-branch(fun,pre);if(owner==sites[2])branches[[b]]$send<-TRUE
    outputs[[k]]<-list(branch=b,owner=owner,indices=if(owner==sites[2])remote else index)
  }
  # Native output tiles bound packets and each individual accumulation.
  groups<-list()
  for(b in seq_along(branches))for(owner in sites) {
    selected<-which(vapply(outputs,function(o)o$branch==b&&o$owner==owner,logical(1)))
    if(length(selected))for(start in seq.int(1L,length(selected),by=16L)) {
      keep<-selected[seq.int(start,min(start+15L,length(selected)))]
      groups[[length(groups)+1L]]<-list(branch=b,owner=owner,outputs=keep)
    }
  }
  product<-function(indices,rows) {
    z<-rep(1,length(rows));for(i in indices)z<-z*v$x[[i]][rows]
    if(any(!is.finite(z)))stop("A row column product exceeds numerical range",call.=FALSE)
    z
  }
  factor<-function(i,rows)functions[[inputs[[i]]$fun]][[inputs[[i]]$rank]][rows]
  combine<-function(b,rows)lapply(functions[[branches[[b]]$fun]],function(z)z[rows]*product(branches[[b]]$pre,rows))
  evaluate<-function(k,rows)product(outputs[[k]]$indices,rows)
  scale<-function(f) {
    top<-0
    for(start in seq.int(1L,parent$n,by=8192L))top<-max(top,abs(unlist(f(seq.int(start,min(start+8191L,parent$n))))))
    z<-if(top==0)1 else 2^ceiling(log2(top));if(z<top)z<-2*z
    if(!is.finite(z))stop("A protected-row normalization exceeds numerical range",call.=FALSE)
    z
  }
  input_scale<-if(site==sites[2])scale(function(rows)lapply(seq_along(inputs),function(i)factor(i,rows))) else 1
  branch_scales<-vapply(seq_along(branches),function(b)if(site==sites[1])scale(function(rows)combine(b,rows)) else 1,numeric(1))
  output_scales<-vapply(seq_along(outputs),function(k)if(outputs[[k]]$owner==site)scale(function(rows)evaluate(k,rows)) else 1,numeric(1))
  input_amplitudes<-vapply(seq_along(inputs),function(i)if(site==sites[2])
    min(1,scale(function(rows)factor(i,rows))/input_scale) else 1,numeric(1))
  branch_amplitudes<-lapply(seq_along(branches),function(b)vapply(seq_along(branches[[b]]$inputs),function(k) {
    if(site!=sites[1])return(1)
    min(1,scale(function(rows)functions[[branches[[b]]$fun]][[k]][rows]*product(branches[[b]]$pre,rows))/branch_scales[b])
  },numeric(1)))
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-parent$n;state$alignment<-parent$alignment
  state$plan<-parent$plan;state$plan$pass<-request;state$plan$pass$parent<-parent$id
  state$site<-site;.model_inherit_admission(parent,state)
  state$row_groups<-groups;state$row_branches<-branches;state$row_outputs<-outputs;state$row_inputs<-inputs
  state$row_factor<-factor;state$row_combine<-combine;state$row_evaluate<-evaluate
  state$row_input_scale<-input_scale;state$row_branch_scales<-branch_scales;state$row_output_scales<-output_scales
  state$row_block<-0L;state$row_input<-0L;state$row_branch<-1L
  packed_owner<-sites[which.max(vapply(sites,function(s)sum(vapply(outputs,function(o)o$owner==s,logical(1))),integer(1)))]
  state$row_graph<-list(Packed=kind%in%c("information","observed")&&length(outputs)>=128L,PackedOwner=state$plan$keys[[packed_owner]],Inputs=length(inputs),Branches=lapply(branches,function(b)list(Inputs=as.list(b$inputs-1L),Send=b$send)),
    Outputs=lapply(groups,function(g)list(Branch=g$branch-1L,Owner=state$plan$keys[[g$owner]],Totals=as.list(paste0("total",g$outputs)))),
    Root=state$root%||%"",Joint=!is.null(state$admission_plan))
  .dsvert_guard_matrix_release(if(is.null(state$eligible))state$n else state$eligible,state$plan$parameters)
  storage$.models[[state$id]]<-state
  list(groups=groups,branches=lapply(branches,function(b)list(inputs=as.list(b$inputs),send=b$send)),inputs=length(inputs),
    input_scale=input_scale,branch_scales=as.list(branch_scales),output_scales=as.list(output_scales),
    input_amplitudes=as.list(input_amplitudes),branch_amplitudes=lapply(branch_amplitudes,as.list),
    function_error=errors,function_amplitude=amplitudes,approximation=as.list(approximation))
}

.model_row_action <- function(state,action,value,number,frame_name=NULL) {
  final<-endsWith(action,"-last")
  if(final) {
    action<-sub("-last$","",action)
    if(!action%in%c("confirm","accept-keys","input","receive","branch","receive2","share","ack"))stop("Invalid final row fragment",call.=FALSE)
  }
  raw<-identical(action,"put-raw")
  request<-if(final) {
    sites<-names(state$plan$keys)
    if(isTRUE(state$row_three)) {
      if(length(number)!=1L||is.na(number)||number<1L||number>length(sites)||sites[number]==state$site)
        stop("Invalid protected-row fragment sender",call.=FALSE)
      peer<-sites[number]
    } else peer<-setdiff(sites,state$site)
    list(message=value,peer=unname(state$plan$keys[[peer]]))
  } else if(raw)list(value=value) else .vert_decode(value)
  if(raw)action<-"put"
  three<-isTRUE(state$row_three);nb<-length(state$row_branches)
  native<-list(Action=if(action%in%c("begin","confirm","keys","accept-keys","put","get"))action else paste0("row-",action),
    Session=state$plan$session,Job=paste0(state$id,"-row"),Number=number,Peer=request$peer%||%"",Message=request$message%||%"")
  sites<-names(state$plan$keys)
  if(action=="begin") {
    fraction<-as.integer(request$fraction)
    if(length(fraction)!=1L||is.na(fraction)||fraction<0L||fraction>1024L)stop("Invalid row precision",call.=FALSE)
    native$Block<-if(is.character(frame_name)&&startsWith(frame_name,"DSLiteEnv_"))8388608L else 131072L
    settings<-.dsvert_disclosure_settings()
    if(!is.null(state$admission_plan)&&!isTRUE(state$admitted))stop("Complete joint admission before protected rows",call.=FALSE)
    counts<-c(unlist(lapply(state$private_counts,function(z)z[-1])),state$category_counts,state$derived_counts)
    if(any(counts>0&counts<settings$nfilter.tab))stop("Model refused: nfilter.tab",call.=FALSE)
    totals<-unlist(lapply(state$row_graph$Outputs,`[[`,"Totals"),use.names=FALSE)
    native$Spec<-list(Name=native$Job,Alignment=state$alignment,Model=.model_encode(state$plan),Route=unname(state$plan$keys[if(three)c(3L,2L,1L) else c(2L,1L,2L)]),
      Factors=as.list(rep("factor",3L)),Totals=as.list(totals),Rows=state$n,Fraction=fraction,
      Maximum=as.character(openssl::bignum("2")^fraction),Row=state$row_graph)
    native$Admission<-list(Rows=state$n,Columns=state$plan$parameters,Subset=settings$nfilter.subset,Tab=settings$nfilter.tab,
      GLM=settings$nfilter.glm,Variables=as.list(setNames(rep(TRUE,1L+length(totals)),c("factor",totals))))
    if(isTRUE(state$admitted)){native$Admission$Grant<-state$grant;native$Admission$Eligible<-state$eligible}
    state$chain_jobs<-native$Job
  }
  if(action%in%c("upload","combine","combine2","evaluate")) {
    rows<-seq.int(state$row_block*state$row_n+1L,min((state$row_block+1L)*state$row_n,if(three)state$row_total else state$n))
    if(action=="upload") {
      native$Values<-state$row_factor(state$row_input+1L,rows)/state$row_input_scale
      state$row_input<-state$row_input+1L
    } else if(action=="combine2") {
      c<-state$row_branch-nb
      if(!three||c<1L||c>length(state$row_combos))stop("Unexpected second row combination",call.=FALSE)
      native$Weights<-lapply(state$row_combine2(c,rows),function(z)z/state$row_combo_scales[c])
    } else if(action=="combine")native$Weights<-lapply(state$row_combine(state$row_branch,rows),function(z)z/state$row_branch_scales[state$row_branch])
    else {
      group<-number+1L
      if(group<1L||group>length(state$row_groups))stop("Unknown row output group",call.=FALSE)
      native$Weights<-lapply(state$row_groups[[group]]$outputs,function(k)state$row_evaluate(k,rows)/state$row_output_scales[k])
    }
  }
  if(action=="checked")native$Valid<-isTRUE(request$valid)
  if(action=="put")native$Value<-request$value
  allowed<-c("begin","confirm","keys","accept-keys","upload","input","combine","evaluate","forward","receive","next","release","share","checked","ack","put","get",
    if(three)c("branch","combine2","forward2","receive2"))
  if(!action%in%allowed)stop("Unknown protected-row operation",call.=FALSE)
  out<-.callMpcTool("chain",native,simplify_output=FALSE)
  if(action=="begin") {
    state$row_n<-out$n
    if(three&&!is.null(out$row_outputs)) {
      if(!isTRUE(state$row_graph$AdaptiveOutputs))stop("Unexpected output subdivision",call.=FALSE)
      state$row_groups<-.model_row_output_groups(state$row_groups,out$row_outputs,state$plan$keys)
      state$row_graph$Outputs<-out$row_outputs
      out$groups<-state$row_groups;out$row_outputs<-NULL
    }
  }
  if(action=="next") {
    state$row_branch<-state$row_branch+1L
    steps<-length(state$row_branches)+if(three)length(state$row_combos) else 0L
    if(state$row_branch>steps){state$row_branch<-1L;state$row_block<-state$row_block+1L;state$row_input<-0L}
  }
  out
}

.model_row_output_groups <- function(groups,outputs,keys) {
  adjusted<-lapply(outputs,function(o) {
    combo<-as.integer(o$Branch)+1L; owner<-match(o$Owner,unlist(keys))
    ids<-as.integer(sub("^total","",unlist(o$Totals)))
    if(length(combo)!=1L||is.na(combo)||combo<1L||length(owner)!=1L||is.na(owner)||
       !length(ids)||anyNA(ids)||any(ids<1L))
      stop("Invalid output subdivision",call.=FALSE)
    list(combo=combo,owner=names(keys)[owner],outputs=ids)
  })
  totals<-function(gs)unlist(lapply(gs,function(g)paste(g$combo,g$owner,unlist(g$outputs),sep="/")),use.names=FALSE)
  if(!length(adjusted)||!identical(totals(groups),totals(adjusted)))
    stop("Output subdivision changed the requested totals",call.=FALSE)
  adjusted
}
