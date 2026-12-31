# Influence guard, layer one: the local own-block leverage check. Before any
# cross sum of a fit leaves, each owner computes inside its server the
# leverages of its own model columns together with the intercept, over the
# rows it admits, and refuses the plan when its k - 1 largest leverages sum to
# tau or more, k = nfilter.subset: fewer than k people would then determine a
# coefficient almost alone. It stops a column that isolates people, built with
# assign functions on this server. Adding columns never lowers a leverage, so
# a joint design that contains this block does no better. Nothing is
# released: the plan proceeds or stops.

# The refusal threshold, chosen from the measured refusal rates
# (bench/leverage/refusals.R): above 2/3, so that a level of 3 people, which
# nfilter.tab admits, never fails alone; isolating columns were refused at
# every measured tau; 0.9 refuses the fewest genuine models.
.dsvert_leverage_tau <- 0.9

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
      stop("Joint model refused: nfilter.subset leverage (fewer than nfilter.subset people would determine a coefficient); a heavy-tailed or extreme column can cause this; consider a log or another transform",call.=FALSE)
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

# This owner's part of every design column, with the intercept first. Its own
# factors enter by every level but the first present one, for every subset of
# the factors of the term, times the term's numeric part: these span what any
# contrast or full coding of the term spans with its margins, without the
# relations of a full coding. Random-effect groups are left out (groups()
# checks each group against the disclosure thresholds and its moments follow
# the per-group rule), so a group slope enters as its plain column. Constant
# columns and exact copies add nothing. The result is a list of columns.
.model_leverage_block <- function(state,columns,rows) {
  site<-state$site;m<-length(rows);x<-list(rep(1,m));seen<-"|"
  is_factor<-function(f)isTRUE(state$metadata[[f$id]]$factor)
  basis<-function(f) {
    b<-state$expressions[[f$id]]
    if(is_factor(f)) {
      if(is.null(b$two))stop("Invalid local design column",call.=FALSE)
      b<-b$two[rows,,drop=FALSE]
      return(b[,colSums(b)>0,drop=FALSE][,-1L,drop=FALSE])
    }
    b<-b[[if(identical(as.integer(f$code),1L))"one" else "two"]]
    if(is.null(b)||f$column<1L||f$column>NCOL(b))stop("Invalid local design column",call.=FALSE)
    b[rows,f$column]
  }
  for(col in columns) {
    alternatives<-if(is.null(col$components))list(col$factors) else lapply(col$components,`[[`,"factors")
    for(factors in alternatives) {
      own<-Filter(function(f)identical(f$site,site)&&!f$id%in%state$group_ids,factors)
      if(!length(own))next
      numeric<-Filter(Negate(is_factor),own);levels<-unique(vapply(Filter(is_factor,own),`[[`,character(1),"id"))
      label<-paste(sort(vapply(numeric,function(f)paste(f$id,f$code,f$column,sep="/"),character(1))),collapse="*")
      value<-Reduce(`*`,lapply(numeric,basis),rep(1,m))
      subsets<-c(list(character()),unlist(lapply(seq_along(levels),function(k)utils::combn(levels,k,simplify=FALSE)),recursive=FALSE))
      for(subset in subsets) {
        key<-paste(label,paste(sort(subset),collapse="*"),sep="|")
        if(key%in%seen)next
        seen<-c(seen,key);parts<-list(value)
        for(id in subset) {
          b<-basis(list(id=id))
          parts<-unlist(lapply(parts,function(v)lapply(seq_len(ncol(b)),function(j)v*b[,j])),recursive=FALSE)
        }
        x<-c(x,parts)
      }
    }
  }
  if(!all(vapply(x,function(v)all(is.finite(v)),logical(1))))stop("A derived model column is not finite",call.=FALSE)
  x[!duplicated(x)&c(TRUE,vapply(x[-1L],function(v)any(v!=v[1L]),logical(1)))]
}

# The sum of the k - 1 largest leverages of x (a matrix, or a list of columns:
# rows are admitted people, the intercept first), from a Householder QR
# accumulated over blocks of rows, so only a block is ever copied. The rank
# follows lm() (tolerance 1e-7). A column found aliased must add nothing (see
# .model_leverage_relation); otherwise a residual below the tolerance may sit
# on one person, which no floating-point leverage rules out, and the result
# is Inf.
.model_leverage_top <- function(x,k,weights=NULL,tol=1e-7,block=8192L) {
  if(k<=1)return(0)
  get<-if(is.list(x))function(rows,cols)matrix(unlist(lapply(x[cols],`[`,rows),use.names=FALSE),length(rows)) else
    function(rows,cols)x[rows,cols,drop=FALSE]
  m<-NROW(if(is.list(x))x[[1L]] else x);p<-if(is.list(x))length(x) else ncol(x)
  starts<-seq.int(1L,m,by=block);slice<-function(s)seq.int(s,min(m,s+block-1L))
  # A triangle with R'R = z'z for the columns that read() returns, in their order (tol=0: no pivoting).
  triangle<-function(read) {
    r<-NULL
    for(s in starts)r<-qr.R(qr(rbind(r,read(slice(s))),tol=0))
    r
  }
  full<-triangle(function(rows)get(rows,seq_len(p)));norms<-sqrt(colSums(full*full))
  q<-qr(full,tol=tol);rank<-q$rank;kept<-q$pivot[seq_len(rank)];R<-qr.R(q)
  inner<-R[seq_len(rank),seq_len(rank),drop=FALSE]
  if(rank<p) {
    b<-backsolve(inner,R[seq_len(rank),-seq_len(rank),drop=FALSE])
    for(j in seq_len(p-rank))
      if(!.model_leverage_relation(get,starts,slice,kept,q$pivot[rank+j],b[,j],inner,norms))return(Inf)
  }
  read<-function(rows)get(rows,kept)
  if(!is.null(weights)) {
    root<-sqrt(weights);read<-function(rows)get(rows,kept)*root[rows];inner<-triangle(read)
  }
  top<-numeric()
  for(s in starts) {
    z<-backsolve(inner,t(read(slice(s))),transpose=TRUE)
    top<-utils::head(sort(c(top,colSums(z*z)),decreasing=TRUE),k-1L)
  }
  sum(top)
}

# An aliased column d adds nothing when its relation to the kept columns holds
# at every row: exactly with few-bit coefficients (copies, power-of-two
# scalings, sums of counts or levels) or with any binary64 coefficients (exact
# changes of coordinates), or, when it holds exactly at no row, within the
# rounding of its real coefficients (a fitted value as a factor). A relation
# that holds exactly at some rows only leaves an exact difference there, which
# released totals keep exactly, so it is refused however small; a real
# relation's own rounding at the other rows hides a difference within it.
.model_leverage_relation <- function(get,starts,slice,kept,d,b,inner,norms) {
  tiny<-function(b){b[abs(b)*norms[kept]<=1e-12*norms[d]]<-0;b}
  b<-tiny(b)
  for(bits in 1:12) {
    unit<-2^(floor(log2(abs(b)))-bits+1);few<-ifelse(b==0,0,round(b/unit)*unit)
    exact<-differ<-FALSE
    for(s in starts) {
      rows<-slice(s);xk<-get(rows,kept);xd<-get(rows,d)
      active<-xd!=0|abs(xk)%*%abs(few)>0;gap<-xd-xk%*%few
      exact<-exact||any(active&gap==0);differ<-differ||any(active&gap!=0)
    }
    if(!differ)return(TRUE)
    if(exact)return(FALSE)
  }
  # Residuals x_d - X b with compensated products and sums, and their scales.
  split<-function(a){c<-134217729*a;h<-c-(c-a);list(h,a-h)}
  last<-slice(starts[length(starts)]);m<-last[length(last)]
  residuals<-function(b) {
    residual<-magnitude<-numeric(m)
    for(s in starts) {
      rows<-slice(s);xk<-get(rows,kept);xd<-get(rows,d)[,1];high<-xd;low<-0
      for(i in which(b!=0)) {
        a<-xk[,i];v<--b[i];product<-a*v;A<-split(a);B<-split(v)
        low<-low+(((A[[1]]*B[[1]]-product)+A[[1]]*B[[2]]+A[[2]]*B[[1]])+A[[2]]*B[[2]])
        total<-high+product;w<-total-high;low<-low+((high-(total-w))+(product-w));high<-total
      }
      residual[rows]<-high+low;magnitude[rows]<-abs(xd)+drop(abs(xk)%*%abs(b))
    }
    list(residual=residual,magnitude=magnitude)
  }
  # One least-squares step on the accurate residual recovers binary64 coefficients.
  r<-residuals(b)$residual;g<-0
  for(s in starts){rows<-slice(s);g<-g+crossprod(get(rows,kept),r[rows])}
  z<-residuals(tiny(drop(b+backsolve(inner,backsolve(inner,g,transpose=TRUE)))))
  active<-z$magnitude>0;scale<-z$magnitude+sqrt(mean(z$magnitude[active]^2))
  zero<-abs(z$residual)<=4*length(kept)*.Machine$double.eps^2*scale
  if(all(zero[active]))return(TRUE)
  if(any(zero[active]))return(FALSE)
  all(abs(z$residual)<=4*.Machine$double.eps*scale)
}

# Expressions that are random-effect groups, by their top-level call.
.model_group_ids <- function(expressions) {
  ids<-vapply(expressions,function(z) {
    e<-tryCatch(parse(text=z$text,keep.source=FALSE),error=function(e)NULL)
    if(length(e)==1L&&is.call(e[[1]])&&identical(e[[1]][[1]],as.name("groups")))z$id else NA_character_
  },character(1))
  unname(ids[!is.na(ids)])
}
