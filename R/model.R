# Complete aligned-cohort producer (draft 3, step 17). Model data never enter
# endpoint arguments or replies. Native commands receive only locally derived
# vectors, admission facts and a deterministic plan.
.model_encode <- function(x) base64_to_base64url(gsub("[\r\n]", "",
  jsonlite::base64_enc(charToRaw(as.character(jsonlite::toJSON(x,
    auto_unbox=TRUE, null="null", digits=17))))))

.model_expression <- function(text, data, missing=FALSE, logical=FALSE) {
  e <- tryCatch(parse(text=text, keep.source=FALSE), error=function(e)NULL)
  allowed <- c("I", "+", "-", "*", "/", "^", "(", "log", "log1p", "exp",
    "expm1", "sqrt", "abs", "sin", "cos", "poly", "scale", "factor", "as.factor",
    "as.numeric", "cbind", "offset", "basis", "one", "groups", "==", "ifelse", "lgamma", "!=", ">", "<", ">=", "<=", "&", "|", "!", "%in%", "c", "is.na", "is.finite")
  valid <- function(x) {
    if(is.symbol(x)) return(as.character(x)%in%names(data))
    if(is.atomic(x)) return(length(x)==1L)
    # The function of every call must itself be one plain allowed name, never an expression that returns a function.
    is.call(x) && is.symbol(x[[1]]) && isTRUE(as.character(x[[1]])%in%allowed) &&
      all(vapply(as.list(x)[-1L],valid,logical(1)))
  }
  if(length(e)!=1L || !valid(e[[1]])) stop("Unsupported or unavailable model expression",call.=FALSE)
  # The expression sees only the data columns and the allowed functions: nothing else is reachable by name.
  helpers<-new.env(parent=emptyenv())
  for(f in setdiff(allowed,c("basis","one","groups"))) {
    home<-if(exists(f,envir=asNamespace("stats"),inherits=FALSE))asNamespace("stats") else baseenv()
    assign(f,get(f,envir=home,mode="function",inherits=FALSE),envir=helpers)
  }
  env<-list2env(as.list(data),parent=helpers)
  helpers$basis<-function(x,i)as.matrix(x)[,i]
  helpers$one<-function(x)rep(1,NROW(x))
  helpers$groups<-function(x) {
    if(anyNA(x))stop("Grouping columns must be complete",call.=FALSE)
    f<-factor(x);sizes<-tabulate(as.integer(f),nlevels(f))
    settings<-.dsvert_disclosure_settings()
    if(any(sizes<max(settings$nfilter.subset,settings$nfilter.tab)))
      stop("A random-effect group is below the disclosure threshold",call.=FALSE)
    out<-matrix(0,length(f),nlevels(f));out[cbind(seq_along(f),as.integer(f))]<-1
    colnames(out)<-as.character(seq_len(nlevels(f)));out
  }
  out<-tryCatch(eval(e[[1]],env),error=function(e)stop("Cannot evaluate a local model expression",call.=FALSE))
  if(is.numeric(out)&&length(out)==1L)out<-rep(out,nrow(data))
  if(is.character(out)||(is.logical(out)&&!logical))out<-factor(out)
  if(NROW(out)!=nrow(data) || (!missing&&anyNA(out)))
    stop("The staged model requires complete aligned rows; joint admission is required for missing values",call.=FALSE)
  if(!is.factor(out)&&!(logical&&is.logical(out))&&(!is.numeric(out)||any(!is.finite(out)&!is.na(out))))
    stop("Model expressions must be finite numeric columns or factors",call.=FALSE)
  out
}

# Two-owner ordering is retained for the admission protocol. Wider Gram jobs
# name one ordered pair each, while their plan still binds the entire roster.
.model_pairs <- function(keys) {
  sites<-names(keys)
  if(length(sites)==2L)return(list(sites,rev(sites)))
  utils::combn(sites,2L,simplify=FALSE)
}

.model_spec <- function(state, direction, fraction) {
  plan<-state$plan; cols<-plan$columns; keys<-unlist(plan$keys)
  if(isTRUE(state$generic))return(.model_product_spec(state,direction,fraction))
  pairs<-list()
  for(i in seq_along(cols))for(j in seq_len(i-1L))
    if(cols[[i]]$site!=cols[[j]]$site&&(!identical(plan$mode,"score-base")||j==1L))
      pairs[[length(pairs)+1L]]<-c(j,i)
  pair<-.model_pairs(plan$keys)[[direction]]
  owner<-pair[1];evaluator<-pair[2]
  selected<-if(length(keys)==2L)pairs[seq_along(pairs)%%2L==direction%%2L] else
    Filter(function(p)setequal(vapply(cols[p],`[[`,character(1),"site"),pair),pairs)
  if(!length(selected)) {
    inputs<-"one";totals<-list(list(Name="count",Weights=list("one")))
  } else {
    index<-vapply(selected,function(p)p[vapply(cols[p],function(z)z$site==owner,logical(1))],integer(1))
    inputs<-unique(paste0("v",index))
    totals<-lapply(seq_along(selected),function(k) {
      p<-selected[[k]];other<-setdiff(p,index[k]);w<-rep("",length(inputs))
      w[match(paste0("v",index[k]),inputs)]<-paste0("v",other)
      list(Name=paste(p,collapse=":"),Weights=as.list(w))
    })
  }
  packing<-.model_packing(state$n,length(inputs),length(totals),fraction)
  list(Name=paste0(state$id,"/",direction,"/",fraction),Owner=keys[[owner]],
    Evaluator=keys[[evaluator]],Alignment=state$alignment,Model=.model_encode(plan),
    Stage="complete-aligned",Rows=state$n,Fraction=fraction,Inputs=as.list(inputs),
    Direct=packing$direct,Packing=packing$stride,
    Norm=.model_norm(state$n,fraction),
    Totals=totals,Maximum=sprintf("%.0f",2^(fraction+ceiling(log2(max(1,sqrt(state$n)))))))
}

vertModelDS <- function(data, model, action, value="", number=0L) {
  # A single opaque literal avoids repeatedly scanning a large relay fragment
  # while a strict expression parser reads the small routing arguments. The
  # ordinary named-argument interface remains available.
  if(missing(model)&&missing(action)) {
    packet<-data
    if(!is.character(packet)||length(packet)!=1L||is.na(packet)||
       !grepl("^[0-9]{8}",packet))stop("Invalid model relay envelope",call.=FALSE)
    size<-as.integer(substr(packet,1L,8L))
    if(size<1L||size>8192L||nchar(packet,type="bytes")<8L+size)
      stop("Invalid model relay envelope",call.=FALSE)
    header<-.vert_decode(substr(packet,9L,8L+size))
    if(!identical(names(header),c("data","model","action","number"))||
       any(!vapply(header[1:3],function(x)is.character(x)&&length(x)==1L&&!is.na(x),logical(1)))||
       length(header$number)!=1L||!is.numeric(header$number)||!is.finite(header$number)||
       header$number<0||header$number!=floor(header$number))stop("Invalid model relay envelope",call.=FALSE)
    data<-header$data;model<-header$model;action<-header$action;number<-header$number
    if(!action%in%c("argument","row-put-raw","row-confirm-last","row-accept-keys-last",
       "row-input-last","row-receive-last","row-branch-last","row-receive2-last","row-share-last","row-ack-last",
       "chain-put-raw","chain-confirm-last","chain-accept-keys-last","chain-receive-last","chain-share-last","chain-ack-last"))
      stop("Invalid model relay envelope operation",call.=FALSE)
    value<-substr(packet,9L+size,nchar(packet,type="bytes"))
  }
  .validate_session_id(model)
  storage<-.session_storage()
  if(is.null(storage$.models))storage$.models<-new.env(parent=emptyenv())
  state<-storage$.models[[model]]
  if(action=="schema") {
    d<-.aligned_data(data,parent.frame());a<-attr(d,"dsvert.alignment",exact=TRUE)
    if(is.null(a))stop("Call ds.vert.align() before fitting a model",call.=FALSE)
    return(list(columns=names(d),alignment=a$id,n=nrow(d)))
  }
  if(action=="imputation") {
    working<-.aligned_data(data,parent.frame())
    return(.model_impute_info("working"))
  }
  if(action=="prepare-joint") {
    if(!is.null(state))stop("Use a fresh model identifier",call.=FALSE)
    return(.model_prepare_joint(data,model,.vert_decode(value),storage,parent.frame()))
  }
  if(action=="prepare") {
    if(!is.null(state))stop("Use a fresh model identifier",call.=FALSE)
    request<-.vert_decode(value)
    d<-.aligned_data(data,parent.frame());a<-attr(d,"dsvert.alignment",exact=TRUE)
    if(is.null(a))stop("Call ds.vert.align() before fitting a model",call.=FALSE)
    if(!is.null(request$subset))stop("Subsets require joint admission; this is the complete aligned-cohort stage",call.=FALSE)
    state<-new.env(parent=emptyenv());state$id<-model;state$n<-nrow(d);state$alignment<-a$id
    state$family<-request$family
    state$expressions<-list();state$roles<-list();meta<-list();guard<-list()
    for(i in seq_along(request$expressions)) {
      z<-request$expressions[[i]]
      x<-.model_expression(z$text,d);guard[[z$id]]<-x
      if(identical(z$role,"response")&&isTRUE(request$family%in%c("poisson","negative.binomial"))&&
         (!is.numeric(x)||any(x<0|x!=floor(x))))stop("Poisson and negative binomial responses must be nonnegative integer counts",call.=FALSE)
      if(identical(z$role,"response")&&identical(request$family,"binomial")) {
        if(is.factor(x))x<-as.numeric(as.integer(x)!=1L)
        if(!is.numeric(x)||NCOL(x)!=1L||any(!x%in%c(0,1)))stop("This binomial producer requires a binary response; grouped outcomes need their normalization producer",call.=FALSE)
      }
      if(identical(z$role,"weight")&&(!is.numeric(x)||any(x<=0)))
        stop("The staged model requires positive complete weights; zero weights require joint admission",call.=FALSE)
      if(identical(z$role,"weight")&&identical(request$family,"binomial")&&any(x!=floor(x)))
        stop("Noninteger binomial weights require their likelihood normalization producer",call.=FALSE)
      if(is.factor(x)&&nlevels(x)<2L)stop("A factor needs at least two levels",call.=FALSE)
      ordinal<-identical(z$role,"response")&&identical(request$family,"ordinal")
      if(ordinal) {
        if(!is.factor(x))stop("An ordinal response needs at least three factor levels",call.=FALSE)
        x<-droplevels(x);levels<-levels(x)
        if(length(levels)<3L)stop("An ordinal response needs at least three observed levels",call.=FALSE)
        x<-as.numeric(x)
      }
      basis<-.model_basis(x)
      if(ordinal)basis$metadata$levels<-as.list(levels)
      meta[[z$id]]<-basis$metadata;basis$metadata<-NULL
      state$expressions[[z$id]]<-basis
      state$roles[[z$id]]<-z$role %||% "predictor"
    }
    if(length(guard)).dsvert_guard_model(as.data.frame(guard,optional=TRUE),1)
    .dsvert_guard_subset(nrow(d))
    # Opaque revision IDs allow cache validation without publishing data hashes.
    if(is.null(storage$.model_versions))storage$.model_versions<-new.env(parent=emptyenv())
    hash<-digest::digest(list(data=d,contrasts=getOption("contrasts")),algo="sha256");old<-storage$.model_versions[[data]]
    if(is.null(old)||!identical(old$hash,hash))old<-list(hash=hash,id=paste(format(openssl::rand_bytes(24)),collapse=""))
    storage$.model_versions[[data]]<-old;state$revision<-old$id
    counts<-.model_eligibility(state,guard)
    state$category_counts<-vapply(state$eligibility[-1],sum,numeric(1))
    state$metadata<-meta;state$group_ids<-.model_group_ids(request$expressions)
    storage$.models[[model]]<-state
    return(list(expressions=meta,n=state$n,alignment=state$alignment,revision=state$revision,counts=as.list(counts)))
  }
  if(is.null(state))stop("Model state was lost; restart the fit",call.=FALSE)
  if(action=="table") {
    # Only admitted counts leave: every one is zero or at least nfilter.tab and
    # the cohort passed nfilter.subset at both owners.
    if(!isTRUE(state$admitted)||!identical(state$family,"table"))stop("Admit the table first",call.=FALSE)
    counts<-do.call(c,state$private_counts)
    # Labels of levels present in this run's joint cohort, with their indices.
    labels<-lapply(state$table_ids,function(id) {
      x<-levels(state$raw[[id]]);present<-which(counts[sprintf("%s:%d",id,seq_along(x))]>0)
      list(index=as.list(present),label=as.list(x[present]))
    })
    names(labels)<-state$table_ids
    return(list(counts=lapply(state$private_counts,as.list),labels=labels))
  }
  if(action=="admitted") {
    if(!isTRUE(state$admitted))stop("Complete both owners admission first",call.=FALSE)
    .model_admission_basis(state)
    return(list(expressions=state$metadata,n=state$n,alignment=state$alignment,revision=state$revision,periods=state$periods))
  }
  if(action=="argument") {
    if(number==1L)state$argument<-character()
    if(number!=length(state$argument)+1L||nchar(value,type="bytes")>131072L)stop("Invalid model argument frame",call.=FALSE)
    state$argument<-c(state$argument,value);return(list(ready=TRUE))
  }
  if(action%in%c("pass","bands","series")) {
    if(!nzchar(value)){value<-paste0(state$argument,collapse="");state$argument<-NULL}
    request<-.vert_decode(value)
    if(action=="pass")return(.model_score_pass(state,request,storage))
    if(action=="bands")return(.model_score_bands(state,request))
    return(.model_score_series(state,request))
  }
  if(action=="plan") {
    if(length(setdiff(state$jobs,state$admission_jobs)))stop("The model plan is already bound to protected work",call.=FALSE)
    # A new plan voids the completion of any earlier one.
    state$planned<-FALSE;state$done<-integer()
    p<-.vert_decode(value)
    if(!is.null(state$admission_plan)) {
      fixed<-c("session","alignment","n","keys","formula","mode","family","weight","expressions","subsets","na.action","revisions")
      if(!identical(.model_encode(p[fixed]),.model_encode(state$admission_plan[fixed])))
        stop("The statistical plan differs from the admitted model",call.=FALSE)
    }
    state$plan<-p
    if(!identical(p$alignment,state$alignment)||p$n!=state$n||length(p$keys)<2L||!identical(p$family,state$family))
      stop("The model does not match the aligned cohort",call.=FALSE)
    own<-.callMpcTool("service-key",list(root=.dsvert_state_root()))$key
    site<-names(p$keys)[vapply(p$keys,identical,logical(1),y=own)]
    if(length(site)!=1)stop("The model roles do not match this server",call.=FALSE)
    state$site<-site;state$values<-list(one=rep(1,state$n));state$means<-state$scales<-numeric()
    if(!is.null(p$offsets)) {
      offsets<-vapply(Filter(function(e)identical(e$site,site),p$offsets),`[[`,character(1),"id")
      if(!setequal(offsets,names(state$roles)[unlist(state$roles)=="offset"]))
        stop("The offset locations differ from the prepared model",call.=FALSE)
    }
    terms<-tryCatch(stats::terms(stats::as.formula(p$formula,env=baseenv())),error=function(e)NULL)
    if(is.null(terms)||!length(p$columns)||any(!vapply(p$columns,function(x)x$site%in%c(names(p$keys),"joint"),logical(1))))
      stop("Invalid expanded model plan",call.=FALSE)
    parameters<-length(p$columns)-attr(terms,"response")+attr(terms,"intercept")
    if(state$family=="ordinal") {
      if(!is.null(state$metadata$e1$levels)&&!identical(.model_encode(state$metadata$e1$levels),.model_encode(p$levels)))
        stop("The ordinal levels differ from the admitted response",call.=FALSE)
      parameters<-parameters+length(p$levels)-2L
    }
    if(state$family=="survival") {
      if(is.null(state$periods)||!identical(as.integer(unlist(p$periods)),state$periods)||
         !identical(.model_encode(as.list(.model_survival_breaks(p$breaks))),.model_encode(as.list(state$breaks)))||attr(terms,"intercept")!=1L)
        stop("The survival periods differ from the admitted model",call.=FALSE)
      parameters<-parameters+state$periods-1L
    }
    if(p$parameters!=parameters)stop("The parameter count does not match the expanded design",call.=FALSE)
    if(!is.null(p$ipw)).model_ipw_prepare(state)
    coordinates<-.model_coordinate_plan(state,terms);p<-state$plan
    # Three or more owners with a joint admission: every total of the model is a
    # chain product through every owner, each multiplying in its own eligibility.
    multi<-length(p$keys)>2L&&!is.null(state$admission_plan)
    # Survival admits its period counts with any cohort; on three owners its
    # protected-row factors carry every owner's eligibility.
    if(multi&&(!isTRUE(state$admitted)||!(state$family%in%c("gaussian","poisson")||(state$family%in%c("binomial","negative.binomial","ordinal","survival")&&length(p$keys)==3L))))
      stop("A private cohort across three or more owners needs every owner's completed admission and a supported separable-link model",call.=FALSE)
    if(!identical(p$normalize,FALSE)&&!is.null(p$normalize)||multi||!is.null(p$ipw)||(!is.null(state$mask)&&state$eligible!=state$n)||identical(p$mode,"totals")||any(vapply(p$columns,function(x)x$site=="joint"||!is.null(x$components),logical(1)))||!is.null(p$weight)) {
      if(length(p$keys)>2L) {
        out<-.model_chain_products(state);state$planned<-TRUE
        return(c(list(ready=TRUE,coordinates=coordinates),out))
      }
      .model_products(state);state$planned<-TRUE
      return(list(ready=TRUE,coordinates=coordinates))
    }
    local<-which(vapply(p$columns,function(x)identical(x$site,site),logical(1)))
    raw<-list()
    for(i in local) {
      col<-p$columns[[i]];v<-rep(1,state$n)
      for(f in col$factors) {
        b<-state$expressions[[f$id]][[if(f$code==1)"one" else "two"]]
        if(is.null(b)||f$column<1||f$column>ncol(b))stop("Invalid local design column",call.=FALSE)
        v<-v*b[,f$column]
      }
      if(any(!is.finite(v)))stop("A derived model column is not finite",call.=FALSE)
      raw[[paste0("v",i)]]<-v
      m<-mean(v);z<-v-m;scale<-sqrt(sum(z*z)/state$n)
      if(scale==0)scale<-1
      state$values[[paste0("v",i)]]<-z/scale
      state$means[paste0("v",i)]<-m;state$scales[paste0("v",i)]<-scale
    }
    .dsvert_guard_matrix_release(state$n,p$parameters)
    if(length(raw)).model_guard_products(state,raw)
    .model_guard_leverage(state)
    state$local<-local;state$done<-integer();state$planned<-TRUE
    return(list(ready=TRUE,coordinates=coordinates))
  }
  if(action=="local") {
    required<-which(vapply(.model_pairs(state$plan$keys),function(pair)state$site%in%pair,logical(1)))
    if(!setequal(state$done,required))stop("Complete every local owner pair before releasing model moments",call.=FALSE)
    if(isTRUE(state$generic)) {
      w<-state$plan$weight
      log_weights<-if(is.null(state$mask)&&!is.null(w)&&w$site==state$site)sum(log(state$expressions[[w$id]]$one[,1])) else 0
      weight_min<-if(!is.null(w)&&w$site==state$site)2^floor(log2(min(state$expressions[[w$id]]$one[if(is.null(state$mask))rep(TRUE,state$n) else state$mask,1]))) else 1
      return(list(generic=TRUE,n=if(is.null(state$eligible))state$n else state$eligible,means=as.list(state$means),scales=as.list(state$scales),log_weights=log_weights,
        weight_min=weight_min,function_error=state$function_error,function_amplitude=state$function_amplitude,
        approximation=as.list(state$approximation),ipw_design_radius=state$ipw_design_radius,ipw_error=state$ipw_error))
    }
    x<-do.call(cbind,state$values[paste0("v",state$local)])
    return(list(n=if(is.null(state$eligible))state$n else state$eligible,index=as.list(state$local),means=as.list(unname(state$means)),
      scales=as.list(unname(state$scales)),scatter=if(length(state$local))unname(crossprod(x)) else list()))
  }
  if(startsWith(action,"row-"))return(.model_row_action(state,sub("^row-","",action),value,number,attr(parent.frame(),"name",exact=TRUE)))
  if(startsWith(action,"achain-"))return(.model_admission_chain(state,sub("^achain-","",action),value,number))
  if(startsWith(action,"chain-"))return(.model_chain_action(state,sub("^chain-","",action),value,number,attr(parent.frame(),"name",exact=TRUE)))
  if(action=="close") {
    chains<-c(state$chain_jobs,if(!is.null(state$admission_chains))state$admission_jobs)
    if(length(chains))for(j in chains)try(.callMpcTool("chain",list(Action="close",Job=j)),silent=TRUE)
    if(length(state$jobs))for(j in state$jobs)try(.callMpcTool("cross",list(Action="close",Job=j)),silent=TRUE)
    storage$.models[[model]]<-NULL
    return(list(closed=TRUE))
  }
  # A final transport fragment accompanies its consuming phase directly. The
  # worker appends it to prior numbered fragments before authenticating the
  # complete packet; no payload is interpreted as an R expression.
  final<-endsWith(action,"-last")
  if(final) {
    action<-sub("-last$","",action)
    if(!action%in%c("confirm","accept-keys","add","share","ack","reveal-counts",
      "unmask-counts","receive-counts","ack-counts","confirm-admission"))
      stop("Invalid final-fragment operation",call.=FALSE)
  }
  request<-if(final)list(direction=state$direction,admission=isTRUE(state$admission_phase),message=value) else
    if(action%in%c("put","get"))list() else .vert_decode(value)
  if(action=="admission-plan"||isTRUE(request$admission)||(action%in%c("put","get")&&isTRUE(state$admission_phase)))
    return(.model_admission(state,action,request,number,value,parent.frame()))
  direction<-if(action%in%c("put","get"))state$direction else as.integer(request$direction)
  pairs<-.model_pairs(state$plan$keys)
  if(length(direction)!=1L||is.na(direction)||!direction%in%seq_along(pairs)||
     !state$site%in%pairs[[direction]])stop("Invalid model direction",call.=FALSE)
  state$direction<-direction
  job<-paste0(model,"-",direction)
  native<-list(Action=action,Session=state$plan$session,Job=job,Number=number)
  if(action=="put")native$Value<-value
  else if(action!="get")native$Message<-request$message %||% ""
  if(action=="begin") {
    if(is.null(state$plan)||!isTRUE(state$planned))stop("Complete the expanded model checks first",call.=FALSE)
    fraction<-as.integer(request$fraction)
    if(length(fraction)!=1||fraction<0||fraction>1024)stop("Invalid numeric precision",call.=FALSE)
    native$Spec<-.model_spec(state,direction,fraction)
    if(!is.null(state$admission_plan)) {
      if(!isTRUE(state$admitted))stop("Complete joint admission before model shares",call.=FALSE)
      native$Spec$Stage<-"joint-admitted";native$Spec$Root<-state$root
    }
    # DSLite passes calls in-process. Remote connectors retain the conservative
    # 128 KiB framing already used for alignment.
    name<-attr(parent.frame(),"name",exact=TRUE)
    native$Block<-if(is.character(name)&&startsWith(name,"DSLiteEnv_"))8388608L else 131072L
    settings<-.dsvert_disclosure_settings()
    level_counts<-c(unlist(lapply(state$private_counts,function(z)z[-1])),state$category_counts,state$derived_counts)
    if(any(level_counts>0&level_counts<settings$nfilter.tab))stop("Model refused: nfilter.tab",call.=FALSE)
    native$Admission<-list(Rows=state$n,Columns=state$plan$parameters,
      Subset=settings$nfilter.subset,Tab=settings$nfilter.tab,GLM=settings$nfilter.glm,
      Variables=as.list(setNames(rep(TRUE,length(state$values)),names(state$values))))
    if(isTRUE(state$admitted)) {
      native$Admission$Grant<-state$grant;native$Admission$Eligible<-state$eligible
    }
    state$spec<-native$Spec;state$jobs<-unique(c(state$jobs,job));state$count<-0L
  }
  if(action%in%c("upload","add")) {
    capacity<-8192L/state$spec$Packing
    start<-state$count*capacity
    end<-min(start+capacity,state$n*length(state$spec$Inputs))
    if(action=="upload")native$Values<-numeric() else native$Weights<-list()
    at<-start
    while(at<end) {
      input<-at%/%state$n+1L;row<-at%%state$n
      size<-min(end-at,state$n-row);rows<-seq.int(row+1L,row+size)
      if(action=="upload")native$Values<-c(native$Values,.model_values(state,state$spec$Inputs[[input]],rows)[[1]])
      else {
        ids<-unique(unlist(lapply(state$spec$Totals,function(x)x$Weights[[input]])))
        ids<-ids[nzchar(ids)];values<-.model_values(state,ids,rows)
        for(id in ids) {
          if(is.null(native$Weights[[id]]))native$Weights[[id]]<-numeric(end-start)
          native$Weights[[id]][seq.int(at-start+1L,at-start+size)]<-values[[id]]
        }
      }
      at<-at+size
    }
    state$count<-state$count+1L
  }
  if(action=="checked")native$Valid<-isTRUE(request$valid)
  allowed<-c("begin","confirm","keys","accept-keys","upload","add","finish","share","checked","ack","get","put")
  if(!action%in%allowed)stop("Unknown model operation",call.=FALSE)
  out<-.callMpcTool("cross",native,simplify_output=FALSE)
  if(action=="ack")state$done<-unique(c(state$done,direction))
  if(action=="begin")out$spec<-state$spec
  out
}

# A design interaction is a product of local basis columns. Products of two
# design columns still separate into one local factor per owner.
.model_product_layout <- function(plan) {
  cols<-plan$columns;sites<-names(plan$keys);layout<-list()
  add<-function(name,indices,from=cols) {
    components<-list(list(coef=1,factors=list()))
    for(i in indices) {
      options<-from[[i]]$components
      if(is.null(options))options<-list(list(coef=1,factors=from[[i]]$factors))
      next_components<-list()
      for(a in components)for(b in options)next_components[[length(next_components)+1L]]<-
        list(coef=a$coef*b$coef,factors=c(a$factors,b$factors))
      components<-next_components
    }
    if(!is.null(plan$ipw_terms)) {
      expanded<-list()
      for(component in components)for(term in plan$ipw_terms)
        expanded[[length(expanded)+1L]]<-list(coef=component$coef,factors=c(component$factors,term))
      components<-expanded
    }
    for(k in seq_along(components)) {
    factors<-components[[k]]$factors
    parts<-lapply(sites,function(s) {
      own<-Filter(function(x)identical(x$site,s),factors)
      if(!is.null(plan$weight)&&plan$weight$site==s)own<-c(own,list(plan$weight))
      labels<-vapply(own,function(x)paste(x$id,x$code,x$column,sep="/"),character(1))
      own<-own[order(labels)]
      coefficient<-if(s==sites[1])components[[k]]$coef else 1
      list(id=paste0("v",digest::digest(.model_encode(list(factors=own,coef=coefficient)),algo="sha256",serialize=FALSE)),
        factors=own,coef=coefficient)
    });names(parts)<-sites
    layout[[length(layout)+1L]]<<-list(name=paste(name,k,sep="#"),parts=parts)
    }
  }
  add("mass",integer())
  for(i in seq_along(cols))add(paste0("mean:",i),i)
  if(!identical(plan$mode,"totals"))for(i in seq_along(cols))for(j in seq_len(i))
    if(!identical(plan$mode,"score-base")||i==j||j==1L)add(paste(i,j,sep=":"),c(i,j))
  # Weighted squares of the propensity design bound how far its coefficient
  # error moves a weighted score; they are not design columns.
  if(!is.null(plan$ipw_terms))for(k in seq_along(plan$ipw$columns)[-1L])add(paste0("ipw:",k),c(k,k),plan$ipw$bound_columns %||% plan$ipw$columns)
  layout
}

.model_products <- function(state) {
  state$generic<-TRUE;state$layout<-.model_product_layout(state$plan)
  if(!is.null(state$mask)&&!is.null(state$plan$weight)) {
    sites<-names(state$plan$keys);w<-state$plan$weight
    parts<-setNames(lapply(sites,function(s)list(id="logweights",factors=list(),coef=1,logweight=w$site==s)),sites)
    state$layout[[length(state$layout)+1L]]<-list(name="logweights#1",parts=parts)
  }
  raw<-list();state$values<-list();state$means<-state$scales<-numeric()
  for(total in state$layout) {
    part<-total$parts[[state$site]];id<-part$id
    if(id%in%names(state$values))next
    v<-rep(part$coef,state$n)
    for(f in part$factors) {
      b<-state$expressions[[f$id]][[if(f$code==1)"one" else "two"]]
      if(is.null(b)||f$column<1||f$column>ncol(b))stop("Invalid local product column",call.=FALSE)
      v<-v*b[,f$column]
    }
    if(isTRUE(part$logweight)) {
      w<-state$plan$weight;v<-rep(0,state$n);v[state$mask]<-log(state$expressions[[w$id]]$one[state$mask,1])
    }
    if(!is.null(state$mask))v[!state$mask]<-0
    if(any(!is.finite(v)))stop("A model product exceeds numerical range",call.=FALSE)
    raw[[id]]<-v;m<-if(is.null(state$mask)&&(is.null(state$plan$normalize)||identical(state$plan$normalize,FALSE)))mean(v) else 0;z<-v-m
    top<-max(abs(z));scale<-if(top==0)1 else top*sqrt(mean((z/top)^2))
    if(!is.null(state$mask)||!identical(state$plan$normalize,FALSE)&&!is.null(state$plan$normalize))scale<-2^ceiling(log2(scale))
    if(scale==0)scale<-1
    state$means[id]<-m;state$scales[id]<-scale;state$values[[id]]<-z/scale
  }
  if(!is.null(state$mask)&&!isTRUE(state$admitted))stop("Complete joint admission before preparing moments",call.=FALSE)
  if(!is.null(state$plan$ipw)||state$family%in%c("negative.binomial","ordinal","survival")) {
    # Admission concerns the fitted design. A sufficient-statistic product
    # such as y times a rare indicator is not an additional model column.
    # The NB score producer only accepts locally held design columns.
    raw<-list()
    for(col in state$plan$columns)if(col$site==state$site) {
      v<-rep(1,state$n)
      for(f in col$factors)v<-v*state$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
      raw[[col$name]]<-v
    }
  }
  .model_guard_products(state,raw)
  .model_guard_leverage(state)
  state$done<-integer()
}

.model_product_spec <- function(state,direction,fraction) {
  plan<-state$plan;keys<-unlist(plan$keys);owner<-names(keys)[direction];evaluator<-setdiff(names(keys),owner)
  totals<-if(!is.null(state$layout[[1]]$direction))Filter(function(t)t$direction==direction,state$layout) else
    state$layout[seq_along(state$layout)%%2L==direction%%2L]
  components<-function(t)if(is.null(t$components))list(t$parts) else t$components
  inputs<-unique(unlist(lapply(totals,function(t)vapply(components(t),function(c)c[[owner]]$id,character(1)))))
  outputs<-lapply(totals,function(t) {
    weights<-rep("",length(inputs))
    for(c in components(t)) {
      index<-match(c[[owner]]$id,inputs)
      if(nzchar(weights[index]))stop("Repeated input in a score total",call.=FALSE)
      weights[index]<-c[[evaluator]]$id
    }
    list(Name=t$name,Weights=as.list(weights))
  })
  terms<-max(vapply(outputs,function(out)sum(nzchar(unlist(out$Weights))),integer(1)))
  packing<-.model_packing(state$n,length(inputs),length(outputs),fraction,terms)
  list(Name=paste0(state$id,"/",direction,"/",fraction),Owner=keys[[owner]],Evaluator=keys[[evaluator]],
    Alignment=state$alignment,Model=.model_encode(plan),Stage="complete-aligned",Rows=state$n,
    Fraction=fraction,Inputs=as.list(inputs),Totals=outputs,
    Direct=packing$direct,Packing=packing$stride,
    Norm=.model_norm(state$n,fraction),
    Maximum=sprintf("%.0f",2^(fraction+ceiling(log2(max(1,sqrt(state$n)))))))
}

.model_norm <- function(n,fraction) as.character(
  openssl::bignum(sprintf("%.0f",n))*openssl::bignum("2")^(2*fraction+2L))

# Use the actual CRT capacity for each candidate layout, with the same scalar
# selection as ring construction. Both owners derive and commit this layout.
.model_packing <- function(rows,inputs,outputs,fraction=40L,terms=1L) {
  .callMpcTool("cross",list(Action="layout",Rows=rows,Inputs=inputs,
    Outputs=outputs,Fraction=fraction,Terms=terms))
}
