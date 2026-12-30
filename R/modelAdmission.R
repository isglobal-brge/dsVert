# Admission replies contain masked residues or sealed peer messages. Counts
# returned by the native worker are retained here and never cross the endpoint.
.model_admission_spec <- function(state,direction) {
  p<-state$admission_plan;keys<-unlist(p$keys);owner<-names(keys)[direction]
  evaluator<-setdiff(names(keys),owner);counts<-unlist(p$counts[[owner]])
  inputs<-unlist(lapply(counts,function(name)c(name,paste0(name,":beta"))))
  totals<-lapply(seq_along(inputs),function(i) {
    weights<-rep("",length(inputs));weights[i]<-"eligible"
    list(Name=inputs[i],Weights=as.list(weights))
  })
  list(Name=paste0(state$id,"/admission/",direction),Owner=keys[[owner]],Evaluator=keys[[evaluator]],
    Alignment=state$alignment,Model=.model_encode(p),Root=state$root,Stage="joint-admission",Admission=TRUE,
    Rows=state$n,Fraction=0L,Maximum="1",Norm=as.character(state$n),Counts=as.list(counts),
    Inputs=as.list(inputs),Totals=totals,Direct=length(totals)*413696 < 34957312-206848)
}

.model_admission <- function(state,action,request,number,value,frame) {
  if(action=="admission-plan") {
    p<-request
    if(length(state$jobs)||!identical(p$alignment,state$alignment)||p$n!=state$n||length(p$keys)!=2L)
      stop("The admission plan does not match the model",call.=FALSE)
    own<-.callMpcTool("service-key",list(root=.dsvert_state_root()))$key
    site<-names(p$keys)[vapply(p$keys,identical,logical(1),y=own)]
    if(length(site)!=1L||!identical(unlist(p$counts[[site]],use.names=FALSE),names(state$eligibility)))
      stop("The admission categories do not match the local model",call.=FALSE)
    if(!is.null(state$raw)) {
      own_expressions<-unname(Filter(function(z)identical(z$site,site),p$expressions))
      if(!identical(.model_encode(own_expressions),.model_encode(state$definitions))||
         !identical(.model_encode(p$subsets[[site]]),.model_encode(state$subset))||
         !identical(p$na.action,state$na.action)||!identical(p$revisions[[site]],state$revision))stop("The admission definitions do not match the local model",call.=FALSE)
      for(id in names(state$metadata))if(!identical(.model_encode(p$metadata[[id]]),.model_encode(state$metadata[[id]])))
        stop("The admission basis does not match the local model",call.=FALSE)
    }
    state$site<-site;state$root<-.model_encode(p);state$admission_plan<-p
    state$private_counts<-vector("list",2);state$admission_jobs<-paste0(state$id,"-admission-",1:2)
    state$jobs<-state$admission_jobs
    return(list(ready=TRUE))
  }
  if(is.null(state$admission_plan))stop("Agree the admission plan first",call.=FALSE)
  direction<-if(action%in%c("get","put"))state$direction else as.integer(request$direction)
  if(length(direction)!=1L||!direction%in%1:2)stop("Invalid admission direction",call.=FALSE)
  state$direction<-direction;state$admission_phase<-TRUE
  native<-list(Action=action,Session=state$admission_plan$session,Job=state$admission_jobs[[direction]],Number=number)
  if(action=="put")native$Value<-value
  else if(action!="get")native$Message<-request$message %||% ""
  if(action=="begin") {
    native$Spec<-.model_admission_spec(state,direction);state$spec<-native$Spec;state$count<-0L
    name<-attr(frame,"name",exact=TRUE)
    native$Block<-if(is.character(name)&&startsWith(name,"DSLiteEnv_"))8388608L else 131072L
  }
  if(action%in%c("begin","admit")) {
    settings<-.dsvert_disclosure_settings()
    variables<-unlist(lapply(names(state$eligibility),function(id)c(id,paste0(id,":beta"))))
    native$Admission<-list(Rows=state$n,Columns=state$admission_plan$parameters,
      Subset=settings$nfilter.subset,Tab=settings$nfilter.tab,GLM=settings$nfilter.glm,
      Variables=as.list(setNames(rep(TRUE,length(variables)),variables)))
    if(action=="admit") {
      if(!is.null(state$raw)) {
        n<-state$private_counts[[1]][["eligible"]]
        if(n>=settings$nfilter.subset&&any(vapply(state$numeric_frequencies,function(top)n<=top,logical(1))))
          stop("Joint model refused: nfilter.tab requires the unresolved joint numeric-category operation",call.=FALSE)
        native$Admission$Columns<-.model_admission_parameters(state)
      }
      native$OtherJob<-state$admission_jobs[[3L-direction]]
    }
  }
  if(action%in%c("upload","add")) {
    blocks<-ceiling(state$n/8192);index<-state$count%/%blocks+1L
    if(state$count<length(state$spec$Inputs)*blocks) {
      rows<-seq.int((state$count%%blocks)*8192+1,min(state$n,(state$count%%blocks+1)*8192))
      if(action=="upload") {
        id<-sub(":beta$","",state$spec$Inputs[[index]])
        native$Values<-state$eligibility[[id]][rows]
      } else native$Weights<-list(eligible=state$eligibility$eligible[rows])
    }
    state$count<-state$count+1L
  }
  if(action=="checked")native$Valid<-isTRUE(request$valid)
  if(action=="verify-counts")native$Residues<-request$residues
  allowed<-c("begin","confirm","keys","accept-keys","upload","add","finish","share","checked","ack","get","put",
    "verify-counts","reveal-counts","unmask-counts","receive-counts","finish-counts","ack-counts","admit","confirm-admission")
  if(!action%in%allowed)stop("Unknown admission operation",call.=FALSE)
  out<-.callMpcTool("cross",native,simplify_output=FALSE)
  if(!is.null(out$counts)) {
    state$private_counts[[direction]]<-setNames(as.integer(unlist(out$counts)),unlist(state$spec$Counts))
    out$counts<-NULL
  }
  if(action=="begin")out$spec<-state$spec
  if(action=="confirm-admission") {
    state$admitted<-isTRUE(out$admitted)
    if(state$admitted) {
      state$eligible<-state$private_counts[[1]][["eligible"]]
      state$grant<-state$admission_jobs[[direction]];state$admission_phase<-FALSE
    }
  }
  out
}

.model_eligibility <- function(state,raw) {
  state$eligibility<-list(eligible=rep(1,state$n))
  for(id in names(raw)) {
    x<-raw[[id]]
    if(is.factor(x)) {
      for(k in seq_len(nlevels(x)))state$eligibility[[paste(id,k,sep=":")]]<-as.numeric(as.integer(x)==k)
    } else for(j in seq_len(NCOL(x))) {
      value<-as.matrix(x)[,j];levels<-sort(unique(value))
      if(length(levels)==2L)for(k in 1:2)state$eligibility[[paste(id,j,k,sep=":")]]<-as.numeric(value==levels[k])
    }
  }
  names(state$eligibility)
}

.model_basis <- function(x,contrast_options=getOption("contrasts")) {
  if(is.factor(x)) {
    if(nlevels(x)<2L)return(list(one=matrix(0,length(x),0),two=matrix(0,length(x),nlevels(x)),
      metadata=list(factor=TRUE,one=list(),two=as.list(levels(x)))))
    if(is.null(attr(x,"contrasts",exact=TRUE)))attr(x,"contrasts")<-contrast_options[1L+is.ordered(x)]
    a<-stats::contrasts(x,TRUE);b<-stats::contrasts(x,FALSE)
    labels<-function(m)if(is.null(colnames(m)))as.character(seq_len(ncol(m))) else colnames(m)
    list(one=a[as.integer(x),,drop=FALSE],two=b[as.integer(x),,drop=FALSE],
      metadata=list(factor=TRUE,one=as.list(labels(a)),two=as.list(labels(b)),contrasts=unname(a)))
  } else {
    b<-as.matrix(x);names<-if(ncol(b)==1L)"" else colnames(b)
    if(is.null(names))names<-as.character(seq_len(ncol(b)))
    list(one=b,two=b,metadata=list(factor=FALSE,one=as.list(names),two=as.list(names)))
  }
}

.model_prepare_joint <- function(data,model,request,storage,frame) {
  d<-.aligned_data(data,frame);a<-attr(d,"dsvert.alignment",exact=TRUE)
  if(is.null(a))stop("Call ds.vert.align() before fitting a model",call.=FALSE)
  if(!request$na.action%in%c("na.omit","na.exclude"))
    stop("This joint producer supports na.omit and na.exclude; the requested action needs its joint missingness operation",call.=FALSE)
  state<-new.env(parent=emptyenv());state$id<-model;state$n<-nrow(d);state$alignment<-a$id;state$family<-request$family
  state$contrast_options<-getOption("contrasts")
  state$definitions<-request$expressions;state$subset<-request$subset;state$na.action<-request$na.action
  state$raw<-list();state$roles<-list();state$mask<-rep(TRUE,state$n)
  for(text in request$subset) {
    take<-.model_expression(text,d,missing=TRUE,logical=TRUE)
    if(!is.logical(take)||NCOL(take)!=1L)stop("A subset must be a local logical expression",call.=FALSE)
    state$mask<-state$mask&!is.na(take)&take
  }
  for(z in request$expressions) {
    x<-.model_expression(z$text,d,missing=TRUE)
    state$raw[[z$id]]<-x;state$roles[[z$id]]<-z$role %||% "predictor"
    state$mask<-state$mask&stats::complete.cases(x)
  }
  for(id in names(state$raw)) {
    x<-state$raw[[id]];role<-state$roles[[id]]
    if(role=="weight") {
      if(!is.numeric(x)||NCOL(x)!=1L||any(x[state$mask]<0))stop("Weights must be nonnegative numeric values",call.=FALSE)
      if(state$family%in%c("binomial","survival")&&any(x[state$mask]!=floor(x[state$mask])))
        stop("Noninteger binomial weights require their likelihood normalization producer",call.=FALSE)
      state$mask<-state$mask&!is.na(x)&x>0
    }
  }
  state$eligibility<-list(eligible=as.numeric(state$mask));state$numeric_frequencies<-list();state$metadata<-list()
  for(id in names(state$raw)) {
    x<-state$raw[[id]];role<-state$roles[[id]]
    if(role=="response"&&state$family%in%c("poisson","negative.binomial")&&(!is.numeric(x)||any(x[state$mask]<0|x[state$mask]!=floor(x[state$mask]))))
      stop("Poisson responses must be nonnegative integer counts",call.=FALSE)
    if(role=="response"&&state$family=="ordinal"&&(!is.factor(x)||nlevels(x)<3L))
      stop("An ordinal response needs at least three factor levels",call.=FALSE)
    binary<-(role=="response"&&state$family%in%c("binomial","survival"))||role=="ipw-response"
    if(binary&&!is.factor(x)&&(!is.numeric(x)||NCOL(x)!=1L||any(!x[state$mask]%in%c(0,1))))
      stop("This binomial producer requires a binary response",call.=FALSE)
    if(is.factor(x)) {
      for(k in seq_len(nlevels(x))) {
        value<-as.numeric(state$mask&!is.na(x)&as.integer(x)==k)
        state$eligibility[[paste(id,k,sep=":")]]<-value
      }
    } else for(j in seq_len(NCOL(x))) {
      v<-as.matrix(x)[,j];levels<-sort(unique(v[state$mask]));freq<-as.numeric(table(v[state$mask]))
      if(length(levels)==2L)for(k in 1:2)
        state$eligibility[[paste(id,j,k,sep=":")]]<-as.numeric(state$mask&!is.na(v)&v==levels[k])
      else if(length(levels)>2L&&role!="time")state$numeric_frequencies[[paste(id,j,sep=":")]]<-sum(sort(freq,decreasing=TRUE)[1:2])
    }
    if(binary&&is.factor(x))x<-as.numeric(as.integer(x)!=1L)
    ordinal<-role=="response"&&state$family=="ordinal"
    levels<-if(ordinal)as.list(paste0("level",seq_len(nlevels(x)))) else NULL
    if(ordinal)x<-as.numeric(x)
    meta<-.model_basis(x,state$contrast_options)$metadata
    if(ordinal)meta$levels<-levels
    if(isTRUE(meta$factor)) {
      meta$one<-as.list(paste0("contrast",seq_along(meta$one)));meta$two<-as.list(paste0("level",seq_along(meta$two)));meta$contrasts<-NULL
    }
    state$metadata[[id]]<-meta
  }
  if(state$family=="binomial").model_cross_categories(state)
  if(state$family=="table").model_table_categories(state,request$table)
  if(state$family=="survival") {
    state$breaks<-.model_survival_breaks(request$breaks)
    .model_survival_admission(state,state$breaks)
  }
  if(is.null(storage$.model_versions))storage$.model_versions<-new.env(parent=emptyenv())
  hash<-digest::digest(list(data=d,contrasts=getOption("contrasts")),algo="sha256");old<-storage$.model_versions[[data]]
  if(is.null(old)||!identical(old$hash,hash))old<-list(hash=hash,id=paste(format(openssl::rand_bytes(24)),collapse=""))
  storage$.model_versions[[data]]<-old;state$revision<-old$id;storage$.models[[model]]<-state
  list(expressions=state$metadata,n=state$n,alignment=state$alignment,revision=state$revision,counts=as.list(names(state$eligibility)))
}

# A logistic layout multiplies local binary indicators (the response and factor
# levels) into binary sufficient statistics. Their joint counts are admitted
# like any category, so the derived-column check below can find them instead of
# refusing a private cohort; every such cell is checked against nfilter.tab.
.model_cross_categories <- function(state) {
  roles<-unlist(state$roles);ids<-names(roles)[roles%in%c("response","predictor")]
  names<-names(state$eligibility)
  groups<-lapply(ids,function(id)names[startsWith(names,paste0(id,":"))]);groups<-groups[lengths(groups)>0L]
  if(length(groups)<2L)return(invisible(NULL))
  for(a in seq_len(length(groups)-1L))for(b in seq.int(a+1L,length(groups)))
    for(u in groups[[a]])for(v in groups[[b]])
      state$eligibility[[paste(u,v,sep="*")]]<-state$eligibility[[u]]*state$eligibility[[v]]
  invisible(NULL)
}

# Contingency tables across owners reuse the masked joint counts. Each owner
# counts every combination of its own table variables ("table:e1=i:e3=j"), and the
# level side restricts its eligibility to one combination per run, so the
# other owner's combination counts are the cells of that slice. Every count is
# admitted like any category: zero or at least nfilter.tab.
.model_table_categories <- function(state,levels=NULL) {
  # A level request means the table's variables span owners: both owners would
  # see every cell count, small ones included, through admission. Refuse before
  # any count is formed until the protected comparison keeps small cells hidden.
  if(length(levels))stop("Tables across hospitals wait for the protected comparison that keeps small cells hidden",call.=FALSE)
  roles<-unlist(state$roles);ids<-names(roles)[roles%in%c("response","predictor")]
  groups<-lapply(ids,function(id)sprintf("%s:%d",id,seq_len(nlevels(state$raw[[id]]))))
  if(any(!vapply(ids,function(id)is.factor(state$raw[[id]]),logical(1))))stop("Table variables must be factors",call.=FALSE)
  state$table_ids<-ids
  if(length(ids)) {
    grid<-expand.grid(lapply(groups,seq_along))
    for(r in seq_len(nrow(grid))) {
      v<-state$eligibility$eligible
      for(a in seq_along(ids))v<-v*state$eligibility[[groups[[a]][grid[r,a]]]]
      state$eligibility[[paste0("table:",paste(sprintf("%s=%d",ids,as.integer(grid[r,])),collapse=":"))]]<-v
    }
  }
  for(z in levels) {
    key<-sprintf("%s:%d",z$id,as.integer(z$level))
    if(!z$id%in%ids||is.null(state$eligibility[[key]]))stop("Unknown table level",call.=FALSE)
    state$eligibility$eligible<-state$eligibility$eligible*state$eligibility[[key]]
  }
  invisible(NULL)
}

.model_admission_parameters <- function(state) {
  p<-state$admission_plan;meta<-p$metadata
  byname<-do.call(c,state$private_counts)
  for(id in names(meta))if(isTRUE(meta[[id]]$factor)) {
    levels<-sum(byname[paste(id,seq_along(meta[[id]]$two),sep=":")]>0)
    if(levels!=length(meta[[id]]$two)) {
      meta[[id]]$one<-seq_len(max(0L,levels-1L));meta[[id]]$two<-seq_len(levels)
    }
  }
  terms<-stats::terms(stats::as.formula(p$formula,env=baseenv()));f<-attr(terms,"factors")
  if(length(f)&&attr(terms,"intercept")==0L)for(j in seq_len(ncol(f))) {
    rows<-which(f[,j]!=0);factor<-rows[vapply(rows,function(i)isTRUE(meta[[paste0("e",i)]]$factor),logical(1))]
    if(length(factor)){f[factor[1],j]<-2L;break}
  }
  parameters<-attr(terms,"intercept")
  if(length(f))for(j in seq_len(ncol(f))) {
    rows<-which(f[,j]!=0)
    parameters<-parameters+prod(vapply(rows,function(i)length(meta[[paste0("e",i)]][[if(f[i,j]==1L)"one" else "two"]]),integer(1)))
  }
  if(state$family=="ordinal") {
    response<-names(meta)[vapply(meta,function(x)!is.null(x$levels),logical(1))]
    if(length(response)!=1L)stop("Invalid ordinal response metadata",call.=FALSE)
    parameters<-parameters+sum(byname[paste(response,seq_along(meta[[response]]$levels),sep=":")]>0)-2L
  }
  if(state$family=="survival")parameters<-parameters+.model_survival_counts(state,state$breaks)-1L
  max(1L,parameters)
}

.model_admission_basis <- function(state) {
  if(is.null(state$raw))return(invisible(NULL))
  counts<-do.call(c,state$private_counts);state$expressions<-list();state$metadata<-list()
  for(id in names(state$raw)) {
    x<-state$raw[[id]]
    if(is.factor(x)) {
      present<-counts[paste(id,seq_len(nlevels(x)),sep=":")]>0
      if(!all(present))x<-factor(x,levels=levels(x)[present],ordered=is.ordered(x))
      if((state$roles[[id]]=="response"&&state$family%in%c("binomial","survival"))||state$roles[[id]]=="ipw-response")x<-as.numeric(as.integer(x)!=1L)
      else if(nlevels(x)<2L)stop("A factor needs at least two observed levels",call.=FALSE)
    }
    ordinal<-state$roles[[id]]=="response"&&state$family=="ordinal"
    levels<-if(ordinal)levels(x) else NULL
    if(ordinal) {
      if(length(levels)<3L)stop("An ordinal response needs at least three admitted levels",call.=FALSE)
      x<-as.numeric(x)
    }
    b<-.model_basis(x,state$contrast_options)
    if(ordinal)b$metadata$levels<-as.list(levels)
    state$metadata[[id]]<-b$metadata;b$metadata<-NULL
    state$expressions[[id]]<-lapply(b,function(v){v[!state$mask|!stats::complete.cases(v),]<-0;v})
  }
  if(state$family=="survival"){.model_survival_counts(state,state$breaks);.model_survival_basis(state)}
  invisible(NULL)
}

# Keep the existing derived-column tab checks. A private cohort can reuse an
# already authenticated category count when its local partition is identical;
# otherwise a potentially binary derived column needs the specified operation.
.model_guard_products <- function(state,raw) {
  if(is.null(state$mask)||state$eligible==state$n) {
    .dsvert_guard_model(as.data.frame(raw),state$plan$parameters)
    state$derived_counts<-unlist(lapply(raw,function(v)if(length(unique(v))==2L)as.numeric(table(v)) else numeric()))
    return(invisible(TRUE))
  }
  .dsvert_guard_matrix_release(state$eligible,state$plan$parameters)
  tab<-.dsvert_disclosure_settings()$nfilter.tab;counts<-do.call(c,state$private_counts)
  partition_count<-function(v,value) {
    indicator<-as.numeric(state$mask&v==value);eligible<-as.numeric(state$mask)
    for(name in names(state$eligibility)) {
      if(identical(state$eligibility[[name]],indicator))return(counts[[name]])
      if(identical(eligible-state$eligibility[[name]],indicator))return(state$eligible-counts[[name]])
    }
    NULL
  }
  for(v in raw) {
    own<-v[state$mask];values<-unique(own)
    if(length(values)>2L) {
      frequency<-tabulate(match(own,values));largest<-order(frequency,decreasing=TRUE)[1:2]
      if(state$eligible<=sum(frequency[largest])) {
        sufficient<-any(vapply(values[largest],function(value) {
          count<-partition_count(v,value)
          !is.null(count)&&count>0&&(count==state$eligible||(count>=tab&&state$eligible-count>=tab))
        },logical(1)))
        if(!sufficient)stop("Joint model refused: nfilter.tab requires the joint derived-category operation",call.=FALSE)
      }
    } else if(length(values)==2L) {
      count<-NULL
      for(value in values) {
        count<-partition_count(v,value)
        if(!is.null(count))break
      }
      if(is.null(count))stop("Joint model refused: nfilter.tab requires the joint derived-category operation",call.=FALSE)
      if(any(c(count,state$eligible-count)>0&c(count,state$eligible-count)<tab))
        stop("Joint model refused: nfilter.tab",call.=FALSE)
    }
  }
  invisible(TRUE)
}
