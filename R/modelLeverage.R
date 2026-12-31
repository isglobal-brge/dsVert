# Influence guard, layer one: the local own-block leverage check. Before any
# cross sum of a fit leaves, each owner computes inside its server the
# leverages of its own model columns together with the intercept, over the
# rows it admits, and refuses the plan when its k - 1 largest leverages sum to
# tau or more, k = nfilter.subset: fewer than k people would then determine a
# coefficient almost alone. It stops a column that isolates people, built with
# assign functions on this server. Adding columns never lowers a leverage, so
# the joint model would be refused too. Nothing is released: the plan
# proceeds or stops.

# The refusal threshold. Until the coordinator chooses it from the measured
# refusal rates (bench/leverage), 0.5.
.dsvert_leverage_tau <- 0.5

.model_guard_leverage <- function(state) {
  if(!is.null(state$admission_plan)&&!isTRUE(state$admitted))
    stop("Complete joint admission before preparing moments",call.=FALSE)
  p<-state$plan;k<-.dsvert_disclosure_settings()$nfilter.subset
  rows<-.model_leverage_rows(state)
  # Prior weights at this owner scale its rows, as in the weighted fit.
  w<-p$weight
  weights<-if(!is.null(w)&&identical(w$site,state$site))state$expressions[[w$id]]$one[rows,1] else NULL
  terms<-stats::terms(stats::as.formula(p$formula,env=baseenv()))
  designs<-list(if(attr(terms,"response")==1L)p$columns[-1L] else p$columns)
  # The propensity design of an IPW outcome model is a design of its own.
  if(!is.null(p$ipw))designs[[2L]]<-p$ipw$columns[-1L]
  for(columns in designs) {
    top<-.model_leverage_top(.model_leverage_block(state,columns,rows),k,weights)
    if(is.infinite(top))
      stop("Joint model refused: nfilter.subset leverage (a column is almost a combination of this server's other columns)",call.=FALSE)
    if(top>=.dsvert_leverage_tau)
      stop("Joint model refused: nfilter.subset leverage (fewer than nfilter.subset people would determine a coefficient)",call.=FALSE)
  }
  invisible(TRUE)
}

# The rows this owner admits. A factor level absent from the joint cohort
# leaves its rows without any level: those people are outside the cohort.
.model_leverage_rows <- function(state) {
  rows<-if(is.null(state$mask))rep(TRUE,state$n) else state$mask
  for(id in names(state$expressions))if(isTRUE(state$metadata[[id]]$factor)) {
    levels<-state$expressions[[id]]$two
    if(NCOL(levels))rows<-rows&rowSums(levels)>0
  }
  which(unname(rows))
}

# This owner's part of every design column, with the intercept first. A factor
# enters with all its level indicators: with the intercept they span what any
# contrast spans, and their exact relations are integer sums. Random-effect
# groups are left out (groups() checks each group against the disclosure
# thresholds and its moments follow the per-group rule), so a group slope
# enters as its plain column. Constant columns and exact copies add nothing.
.model_leverage_block <- function(state,columns,rows) {
  site<-state$site;m<-length(rows);x<-list(rep(1,m));seen<-character()
  is_factor<-function(f)isTRUE(state$metadata[[f$id]]$factor)
  for(col in columns) {
    alternatives<-if(is.null(col$components))list(col$factors) else lapply(col$components,`[[`,"factors")
    for(factors in alternatives) {
      own<-Filter(function(f)identical(f$site,site)&&!f$id%in%state$group_ids,factors)
      key<-paste(sort(vapply(own,function(f)if(is_factor(f))f$id else paste(f$id,f$code,f$column,sep="/"),character(1))),collapse="*")
      if(!length(own)||key%in%seen)next
      seen<-c(seen,key);parts<-list(rep(1,m))
      for(f in own) {
        b<-state$expressions[[f$id]]
        if(is_factor(f))b<-b$two else {
          b<-b[[if(identical(as.integer(f$code),1L))"one" else "two"]]
          if(is.null(b)||f$column<1L||f$column>NCOL(b))stop("Invalid local design column",call.=FALSE)
          b<-b[,f$column,drop=FALSE]
        }
        if(is.null(b))stop("Invalid local design column",call.=FALSE)
        b<-b[rows,,drop=FALSE]
        parts<-unlist(lapply(parts,function(v)lapply(seq_len(ncol(b)),function(j)v*b[,j])),recursive=FALSE)
      }
      x<-c(x,parts)
    }
  }
  if(!all(vapply(x,function(v)all(is.finite(v)),logical(1))))stop("A derived model column is not finite",call.=FALSE)
  keep<-!duplicated(x)&c(TRUE,vapply(x[-1L],function(v)any(v!=v[1L]),logical(1)))
  do.call(cbind,x[keep])
}

# The sum of the k - 1 largest leverages of x (rows: admitted people, columns:
# intercept first), from a Householder QR accumulated over blocks of rows. The
# rank follows lm() (tolerance 1e-7). A column found aliased must be an exact
# integer combination of the kept ones, as level indicators are; otherwise a
# residual below the tolerance may sit on one person, which no floating-point
# leverage rules out, and the result is Inf.
.model_leverage_top <- function(x,k,weights=NULL,tol=1e-7,block=8192L) {
  if(k<=1)return(0)
  m<-nrow(x);starts<-seq.int(1L,m,by=block)
  slice<-function(s)seq.int(s,min(m,s+block-1L))
  # A triangle with R'R = z'z, columns in their given order (tol=0: no pivoting).
  triangle<-function(z) {
    r<-NULL
    for(s in starts)r<-qr.R(qr(rbind(r,z[slice(s),,drop=FALSE]),tol=0))
    r
  }
  q<-qr(triangle(x),tol=tol);rank<-q$rank;kept<-q$pivot[seq_len(rank)];R<-qr.R(q)
  inner<-R[seq_len(rank),seq_len(rank),drop=FALSE]
  if(rank<ncol(x)) {
    aliased<-q$pivot[-seq_len(rank)]
    b<-round(backsolve(inner,R[seq_len(rank),-seq_len(rank),drop=FALSE]))
    for(s in starts) {
      rows<-slice(s)
      if(any(x[rows,kept,drop=FALSE]%*%b!=x[rows,aliased,drop=FALSE]))return(Inf)
    }
  }
  if(!is.null(weights)) {
    x<-x[,kept,drop=FALSE]*sqrt(weights);kept<-seq_len(rank);inner<-triangle(x)
  }
  top<-numeric()
  for(s in starts) {
    z<-backsolve(inner,t(x[slice(s),kept,drop=FALSE]),transpose=TRUE)
    top<-utils::head(sort(c(top,colSums(z*z)),decreasing=TRUE),k-1L)
  }
  sum(top)
}

# Expressions that are random-effect groups, by their top-level call.
.model_group_ids <- function(expressions) {
  ids<-vapply(expressions,function(z) {
    e<-tryCatch(parse(text=z$text,keep.source=FALSE),error=function(e)NULL)
    if(length(e)==1L&&is.call(e[[1]])&&identical(e[[1]][[1]],as.name("groups")))z$id else NA_character_
  },character(1))
  unname(ids[!is.na(ids)])
}
