# Three-owner separable links (row spec 2) for f(a+b+c), with a, b, c the
# partial predictors of the owners A, B, C (plan order). Two certified
# two-owner decompositions are combined; no new certified series is needed:
#  1. f(a+s) ~ sum_k g_k(a) h_k(s) on radii (R_A, R_B+R_C), rewritten at
#     skeleton nodes a_m as sum_m lambda_m(a) F_m(s), F_m(s) = sum_k g_k(a_m) h_k(s);
#  2. f(x+y) ~ sum_l U_l(x) V_l(y) on radii (R_A+R_B, R_C), so that
#     f(a_m+b+c) ~ sum_l U_l(a_m+b) V_l(c) for every node.
# Then |f - sum_m lambda_m(a) sum_l U_l(a_m+b) V_l(c)| <= e1 + E + L (e1 + e2),
# with L >= max_a sum_m |lambda_m(a)| and E the rewriting residual.

.model_series3_radii <- function(radius) {
  radius<-as.numeric(unlist(radius))
  if(length(radius)!=3L||any(!is.finite(radius)|radius<0))stop("Invalid three-owner approximation rectangle",call.=FALSE)
  list(outer=c(radius[1],radius[2]+radius[3]),inner=c(radius[1]+radius[2],radius[3]),radius=radius)
}

.model_series3_matrix <- function(cols) {
  value<-do.call(cbind,lapply(cols,function(x)as.numeric(unlist(x))));storage.mode(value)<-"double";value
}

# Skeleton nodes by pivoted QR of the outer a-factors on a Chebyshev grid.
.model_series3_nodes <- function(G,R,threshold=1e-12) {
  r<-ncol(G);grid<-cos((2*seq_len(4L*nrow(G))-1)*pi/(8*nrow(G)))
  values<-vapply(seq_len(r),function(k).model_series_value(grid,G[,k]),numeric(length(grid)))
  if(!is.matrix(values))values<-matrix(values,ncol=r)
  # Singular factors decay geometrically: select and solve on unit-norm columns.
  norms<-sqrt(colSums(values^2));norms[norms==0]<-1;unit<-sweep(values,2,norms,"/")
  # Keep the numerically independent nodes; a least-squares fit of the
  # remaining factors is covered by the certified rewriting residual.
  q<-qr(t(unit),LAPACK=TRUE);diagonal<-abs(diag(qr.R(q)));keep<-max(1L,sum(diagonal>threshold*diagonal[1]))
  nodes<-grid[q$pivot[seq_len(keep)]]*R
  Phi<-vapply(seq_len(r),function(k).model_series_value(nodes/max(R,.Machine$double.xmin),G[,k]),numeric(keep))
  if(!is.matrix(Phi))Phi<-matrix(Phi,nrow=keep)
  # Householder least squares without rank truncation (the nodes are independent).
  lambda<-t(qr.coef(qr(t(sweep(Phi,2,norms,"/")),LAPACK=TRUE),t(sweep(G,2,norms,"/"))))
  if(any(!is.finite(lambda)))stop("The three-owner skeleton is not representable",call.=FALSE)
  list(nodes=nodes,lambda=lambda)
}

.model_series3_propose <- function(radius,kind,tolerance,cache) {
  r<-.model_series3_radii(radius)
  # Split the budget by the skeleton's Lebesgue-type bound L:
  # e1 (1+L) <= tol/4 and e2 L <= tol/4 leave room for the rewriting residual.
  # The skeleton bound is typically 30-50: start the outer budget there.
  t1<-tolerance/256;z1<-.model_logistic_series(r$outer,kind,t1,cache=cache)
  threshold<-min(1e-12,max(32*.Machine$double.eps,tolerance))
  s<-.model_series3_nodes(z1$a,r$radius[1],threshold);lebesgue<-sum(abs(s$lambda))
  if(z1$error*(1+lebesgue)>tolerance/2) {
    t1<-tolerance/(4*(1+lebesgue));z1<-.model_logistic_series(r$outer,kind,t1,cache=cache)
    s<-.model_series3_nodes(z1$a,r$radius[1],threshold);lebesgue<-sum(abs(s$lambda))
  }
  t2<-tolerance/(4*max(1,lebesgue))
  inner<-NULL
  if(!is.null(cache)){key<-paste0(kind,"-inner");if(is.null(cache[[key]]))cache[[key]]<-new.env(parent=emptyenv());inner<-cache[[key]]}
  z2<-.model_logistic_series(r$inner,kind,t2,cache=inner)
  pack<-function(M)lapply(seq_len(ncol(M)),function(k)as.list(M[,k]))
  list(a=pack(z1$a),b=pack(z1$b),u=pack(z2$a),v=pack(z2$b),nodes=as.list(s$nodes),lambda=pack(s$lambda),
    tolerance=c(t1,t2),error=NA_real_)
}

# Every owner certifies the proposal it uses.
.model_series3_verify <- function(proposed,radius,kind,tolerance,cache) {
  r<-.model_series3_radii(radius);m<-.model_series3_matrix
  cache_key<-paste0(kind,"-verified-three")
  previous<-if(is.null(cache))NULL else cache[[cache_key]]
  if(!is.null(previous)&&identical(previous$radius,r$radius)&&
     identical(previous$tolerance,tolerance)&&identical(previous$proposed,proposed))return(previous$value)
  G<-m(proposed$a);H<-m(proposed$b);U<-m(proposed$u);V<-m(proposed$v);Lambda<-m(proposed$lambda)
  nodes<-as.numeric(unlist(proposed$nodes))
  if(!length(nodes)||length(nodes)>ncol(G)||nrow(Lambda)!=nrow(G)||ncol(Lambda)!=length(nodes)||any(!is.finite(c(nodes,Lambda)))||any(abs(nodes)>r$radius[1]))
    stop("Invalid three-owner skeleton",call.=FALSE)
  t<-as.numeric(unlist(proposed$tolerance))
  if(length(t)!=2L||any(!is.finite(t)|t<=0|t>tolerance))stop("Invalid three-owner approximation budget",call.=FALSE)
  z1<-.model_logistic_series(r$outer,kind,t[1],list(a=G,b=H),cache)
  key<-paste0(kind,"-inner");inner<-new.env(parent=emptyenv())
  if(!is.null(cache)){if(is.null(cache[[key]]))cache[[key]]<-new.env(parent=emptyenv());inner<-cache[[key]]}
  z2<-.model_logistic_series(r$inner,kind,t[2],list(a=U,b=V),inner)
  eps<-.Machine$double.eps;d<-nrow(G)
  scaled<-if(r$radius[1]>0)nodes/r$radius[1] else nodes*0
  Phi<-vapply(seq_len(ncol(G)),function(k)
    .Call("dsvert_series_values",as.double(scaled),as.double(G[,k]),PACKAGE="dsVert"),numeric(length(nodes)))
  if(!is.matrix(Phi))Phi<-matrix(Phi,nrow=length(nodes))
  # Bound the rewriting coefficient residual with directed MPFR arithmetic.
  # Phi is evaluated at 128 bits; only its final rounding and argument scaling
  # enter the residual, rather than a binary64 Clenshaw bound times the degree.
  lebesgue<-sum(abs(Lambda))*(1+4*d*eps)
  lambda_norm<-colSums(abs(Lambda))*(1+4*d*eps)
  ie<-if(r$radius[1]==0||r$radius[1]==2^round(log2(r$radius[1])))2^-1074 else eps*max(abs(scaled))+2^-1074
  residual<-vapply(seq_len(ncol(G)),function(k) {
    rounding<-.model_series3_error(G[,k],ie,amplitude=0)
    delta<-rounding+2*eps*abs(Phi[,k])+2^-1074
    .Call("dsvert_series_residual",list(G[,k,drop=FALSE]),Lambda,matrix(Phi[,k],nrow=1L),192L,PACKAGE="dsVert")+
      sum(lambda_norm*delta)
  },numeric(1))
  guard<-1-16*eps*(length(Lambda)+length(Phi)+length(H))
  rewrite<-if(guard>0)sum(residual*colSums(abs(H)))/guard else Inf
  error<-z1$error+rewrite+lebesgue*(z1$error+z2$error)
  value<-list(lambda=Lambda,nodes=nodes,u=U,v=V,radius=r$radius,error=error,lebesgue=lebesgue,
    outer=z1$error,inner=z2$error,rank=c(length(nodes),ncol(U)))
  if(!is.null(cache))cache[[cache_key]]<-list(radius=r$radius,tolerance=tolerance,proposed=proposed,value=value)
  value
}

# Rounding bound of an MPFR Clenshaw value converted to double (as in the
# precise two-owner factors), plus the argument error through the ell-1 norm
# of the derivative's Chebyshev coefficients (|T_k| <= 1).
.model_series3_error <- function(c,input_error,amplitude=sum(abs(c))) {
  degree<-length(c)-1L;j<-0:degree;gamma<-5*2^-127/(1-5*2^-127)
  d<-numeric(degree+2L)
  if(degree>=1L)for(k in degree:1L)d[k]<-d[k+2L]+2*k*c[k+1L]
  derivative<-(sum(abs(d[seq_len(degree)]))-abs(d[1])/2)*(1+1e-6)+degree*4*.Machine$double.eps*sum(abs(c))*degree
  gamma*sum((2*j^2+2*j+1)*abs(c))/(1-gamma*(degree+1)^2)+4*.Machine$double.eps*amplitude+(degree+4)*2^-1074+
    derivative*input_error
}

# Local role factors of one function at this owner: A's skeleton weights,
# B's node-shifted inner factors, C's inner basis, with rounding bounds.
.model_series3_factors <- function(z,v,site) {
  role<-match(site,v$sites);R<-z$radius;eps<-.Machine$double.eps
  values<-function(input,coefficients)vapply(seq_len(ncol(coefficients)),function(k)
    .Call("dsvert_series_values_fast",as.double(input),as.double(coefficients[,k]),PACKAGE="dsVert"),numeric(length(input)))
  bounded<-function(raw,coefficients,ie) {
    raw<-matrix(raw,nrow=length(v$eta))
    old<-vapply(seq_len(ncol(coefficients)),function(k).model_series3_error(coefficients[,k],ie),numeric(1))
    top<-apply(abs(raw),2,max);band<-ifelse(top==0,0,2^ceiling(log2(top)))
    band[band<top]<-2*band[band<top]
    # Only dyadic whole-cohort bands leave the owner. The old coefficient-norm
    # error covers values just outside a band because of evaluation rounding.
    amplitude<-(band+old)*(1+4*eps)+4*2^-1074
    list(value=raw*v$weight,error=vapply(seq_len(ncol(coefficients)),function(k)
      .model_series3_error(coefficients[,k],ie,amplitude[k]),numeric(1)),amplitude=amplitude)
  }
  if(role==1L) {
    input<-if(R[1]>0)v$eta/R[1] else v$eta*0
    ie<-if(R[1]==0||R[1]==2^round(log2(R[1])))2^-1074 else eps*max(abs(input))+2^-1074
    return(bounded(values(input,z$lambda),z$lambda,ie))
  }
  if(role==3L) {
    input<-if(R[3]>0)v$eta/R[3] else v$eta*0
    ie<-if(R[3]==0||R[3]==2^round(log2(R[3])))2^-1074 else eps*max(abs(input))+2^-1074
    return(bounded(values(input,z$v),z$v,ie))
  }
  # B: U_l((a_m+b)/(R_A+R_B)) for every node m (columns ordered m-major).
  span<-R[1]+R[2];r<-length(z$nodes);L<-ncol(z$u)
  out<-matrix(0,length(v$eta),r*L);err<-amplitude<-numeric(r*L)
  for(m in seq_len(r)) {
    shifted<-z$nodes[m]+v$eta
    input<-if(span>0)shifted/span else shifted*0
    ie<-if(span>0)eps*(abs(z$nodes[m])+max(abs(v$eta)))/span else 0
    if(span>0&&span!=2^round(log2(span)))ie<-ie+eps*max(abs(input))
    ie<-ie+4*2^-1074
    cols<-(m-1L)*L+seq_len(L)
    f<-bounded(values(input,z$u),z$u,ie)
    out[,cols]<-f$value;err[cols]<-f$error;amplitude[cols]<-f$amplitude
  }
  list(value=out,error=err,amplitude=amplitude)
}

# The three-owner graph for one pass: C uploads every function's inner basis;
# B forwards, per function, node and B-side pre-columns, the node-shifted
# combination; A combines each function's nodes with its skeleton weights (and
# its pre-columns) and evaluates or passes the row on to the column owner.
# Public scheduling choice: put the narrowest partial predictor at the outer
# skeleton and the widest at the middle owner. The total predictor is unchanged.
.model_row3_order <- function(v,request) {
  if(is.null(request$site_order))return(v)
  order<-as.character(unlist(request$site_order,use.names=FALSE))
  if(length(order)!=3L||anyDuplicated(order)||!setequal(order,v$sites))
    stop("Invalid three-owner role order",call.=FALSE)
  v$sites<-order;v
}

.model_row3_links <- function(parent,request,v,kinds,predictors=list(),bases=NULL) {
  v<-.model_row3_order(v,request)
  if(is.null(parent$series_cache))parent$series_cache<-new.env(parent=emptyenv())
  radius<-as.numeric(unlist(request$radius));own<-match(v$site,v$sites)
  base<-function(fun)if(is.null(bases))fun else bases[[fun]]
  predictor<-function(fun)if(is.null(predictors[[fun]]))v else predictors[[fun]]
  if(length(radius)!=3L||any(!is.finite(radius))||any(vapply(kinds,function(fun)radius[own]<predictor(fun)$radius,logical(1))))
    stop("The approximation rectangle does not contain the local predictor",call.=FALSE)
  series<-factors<-list();approximation<-numeric()
  for(fun in kinds) {
    z<-.model_series3_verify(request$series[[fun]],radius,base(fun),as.numeric(request$tolerance),parent$series_cache)
    series[[fun]]<-z;approximation[fun]<-z$error
    factors[[fun]]<-.model_series3_factors(z,predictor(fun),v$site)
  }
  # Predictor arithmetic perturbs the argument of the complete link. Charging
  # its derivative once preserves cancellation between the skeleton terms.
  # Division/node-addition errors above still belong to the individual factors.
  derivative<-c(mean=.25,information=.25,softplus=1,cmean=.5,cinformation=1,csoftplus=1,cobserved=.43)
  list(series=series,factors=factors,approximation=approximation,
    predictor_error=setNames(vapply(kinds,function(fun)predictor(fun)$error*derivative[base(fun)],numeric(1)),kinds))
}

# A function with no link is one product of local factors. It uses the same
# three-owner graph, including both remote key parts, with ranks (1, 1).
.model_row3_local <- function(value)list(value=matrix(value,ncol=1L),error=0,amplitude=max(abs(value)))

.model_row3_pass <- function(parent,request,storage,v,kinds,outputs,multipliers=list(),predictors=list(),bases=NULL,joint=list(),vary=NULL,prepared=NULL) {
  v<-.model_row3_order(v,request)
  sites<-v$sites;site<-v$site;cols<-v$cols
  if(length(sites)!=3L)stop("The three-owner row producer requires three owners",call.=FALSE)
  .validate_session_id(request$model)
  if(!is.null(storage$.models[[request$model]]))stop("Use a fresh score pass",call.=FALSE)
  if(!is.null(request$outputs)) {
    ids<-unlist(request$outputs,use.names=FALSE)
    if(!identical(request$kind,"information")||!is.numeric(ids)||!length(ids)||
       any(!is.finite(ids)|ids!=floor(ids)|ids<1L|ids>length(outputs))||anyDuplicated(ids))
      stop("Invalid information output selection",call.=FALSE)
    outputs<-outputs[ids]
  }
  if(is.null(prepared)) {
    # Information batches use the same local link factors. Retain one exact
    # request in the admitted model; no row values leave their owner.
    signature<-request[setdiff(names(request),c("model","outputs"))]
    old<-parent$row3_link_cache
    if(!is.null(request$outputs)&&!is.null(old)&&identical(old$site,site)&&identical(old$request,signature)&&identical(old$kinds,kinds))
      prepared<-old$value else {
      prepared<-.model_row3_links(parent,request,v,kinds,predictors,bases)
      if(!is.null(request$outputs))parent$row3_link_cache<-list(request=signature,kinds=kinds,site=site,value=prepared)
    }
  }
  series<-prepared$series;factors<-prepared$factors;approximation<-prepared$approximation
  for(fun in kinds)if(!is.null(multipliers[[fun]])) {
    factors[[fun]]$value<-factors[[fun]]$value*multipliers[[fun]]
    factors[[fun]]$error<-factors[[fun]]$error+4*.Machine$double.eps*(factors[[fun]]$amplitude+factors[[fun]]$error)
  }
  # Every owner's local eligibility stays in the protected product. A local
  # function on a private cohort still needs all remote eligibility factors.
  private<-.model_private_cohort(parent)
  if(private)for(fun in names(factors))factors[[fun]]$value<-factors[[fun]]$value*parent$mask
  proposal<-vapply(kinds,function(fun)digest::digest(request$series[[fun]],algo="sha256"),character(1))
  base<-function(fun)if(is.null(bases))fun else bases[[fun]]
  for(fun in names(joint)) {
    members<-joint[[fun]]
    if(!length(members)||!all(members%in%kinds)||length(unique(proposal[members]))!=1L||is.null(vary))
      stop("A joint function needs members of one series",call.=FALSE)
    series[[fun]]<-series[[members[1]]];approximation[fun]<-max(approximation[members]);proposal[fun]<-proposal[members[1]]
    if(!is.null(bases))bases[[fun]]<-base(members[1])
    factors[[fun]]<-factors[[members[1]]]
    if(identical(site,vary))for(field in c("value","error","amplitude"))
      factors[[fun]][[field]]<-Reduce(`+`,lapply(members,function(m)factors[[m]][[field]]))
    prepared$predictor_error[fun]<-sum(prepared$predictor_error[members])
    kinds<-c(kinds,fun)
  }
  # Period labels share inputs and branches only upstream of the varying owner.
  if(!is.null(vary))for(fun in kinds) {
    alias<-paste(base(fun),proposal[[fun]])
    if(!identical(vary,sites[3]))prepared$aliases[[sites[3]]][[fun]]<-alias
    if(identical(vary,sites[1]))prepared$aliases[[sites[2]]][[fun]]<-alias
  }
  source<-function(fun,owner) {
    alias<-prepared$aliases[[owner]][[fun]]
    if(is.null(alias))fun else alias
  }
  # Intercepts contribute a public factor one. Repeated totals (notably NB's
  # intercept rows reused by dispersion information) need only one release.
  canonical<-vapply(outputs,function(o) {
    indices<-o$indices[vapply(cols[o$indices],function(col)length(col$factors)>0L,logical(1))]
    paste(paste(o$fun,collapse="+"),paste(indices,collapse=","),sep="/")
  },character(1))
  first<-match(canonical,canonical);duplicates<-setNames(as.list(first[first!=seq_along(first)]),which(first!=seq_along(first)))
  kept<-which(first==seq_along(first))
  local_owner<-vapply(outputs,function(o) {
    if(private)return("")
    owners<-unlist(prepared$local_owners[o$fun],use.names=FALSE)
    if(length(owners)!=length(o$fun)||length(unique(owners))!=1L)return("")
    if(any(vapply(cols[o$indices],function(col)length(col$factors)>0L&&col$site!=owners[1L],logical(1))))return("")
    owners[1L]
  },character(1))
  network<-intersect(kept,which(!nzchar(local_owner)))
  # Keep the ordinary graph for a wholly local pass; mixed passes can release
  # local totals directly, just as the admitted Gram releases local blocks.
  if(!length(network)){network<-kept;local_owner[]<-""}
  local_values<-local_errors<-list()
  for(k in intersect(kept,which(local_owner==site))) {
    o<-outputs[[k]];terms<-lapply(o$fun,function(fun)factors[[fun]]$value[,1L])
    value<-Reduce(`+`,terms);magnitude<-Reduce(`+`,lapply(terms,abs))
    for(i in o$indices){value<-value*v$x[[i]];magnitude<-magnitude*abs(v$x[[i]])}
    total<-.Call("dsvert_sum_values",as.double(value),PACKAGE="dsVert")
    absolute<-.Call("dsvert_sum_values",as.double(magnitude),PACKAGE="dsVert")
    local_values[[as.character(k)]]<-total[1]
    operations<-2*(length(o$fun)+length(o$indices))+4
    local_errors[[as.character(k)]]<-total[2]+operations*.Machine$double.eps/(1-operations*.Machine$double.eps)*(absolute[1]+absolute[2])
  }
  # A requested total may sum several functions. Combine their protected rows
  # at A, before release, so no additional constituent totals become visible.
  kinds<-unique(unlist(lapply(outputs[network],`[[`,"fun")))
  # Columns with factors; an intercept needs none.
  real<-function(index)index[vapply(cols[index],function(col)length(col$factors)>0L,logical(1))]
  at<-function(index,s)index[vapply(cols[index],function(col)col$site==s,logical(1))]
  # Each person fills S slots for one group of inner terms. C uploads each
  # group and B sums the groups before forwarding its node combinations.
  # k nodes share a forwarded row when a block has room: slot (person, node
  # position j, inner term l); C's basis is repeated over j.
  S<-min(max(vapply(kinds,function(fun)as.integer(series[[fun]]$rank[2]),integer(1))),
    max(1L,as.integer(floor(16384/parent$n))))
  positions<-max(1L,as.integer(floor(16384/(parent$n*S))))
  if(length(outputs)>=128L||!is.null(request$outputs)) {
    # Information has a branch family for each middle-owner pre-column.
    # Pack more nodes when necessary to avoid retaining all those expanded
    # rows simultaneously at A; cohort blocks remain an internal detail.
    families<-list()
    for(o in outputs) {
      index<-real(o$indices);pre<-if(length(at(index,sites[3])))at(index,sites[2]) else integer()
      for(fun in o$fun)families[[paste(fun,paste(pre,collapse=","),sep="/")]]<-series[[fun]]$rank[1]
    }
    branch_budget<-if(is.null(request$outputs))16L else 32L
    positions<-max(positions,ceiling(max(unlist(families))/max(1L,floor(branch_budget/length(families)))))
  }
  # A constant or null-model function has a single node. Extra node positions
  # only pad zeros and can needlessly force a much larger native ring.
  positions<-min(positions,max(vapply(kinds,function(fun)as.integer(series[[fun]]$rank[1]),integer(1))))
  width<-S*positions;total<-parent$n*width
  person<-function(slots)(slots-1L)%/%width+1L;inner<-function(slots)(slots-1L)%%S+1L
  position<-function(slots)((slots-1L)%%width)%/%S+1L
  inputs<-list();input_of<-list()
  for(fun in kinds)for(first in seq.int(1L,series[[fun]]$rank[2],by=S)) {
    label<-paste(source(fun,sites[3]),first,sep="/")
    i<-which(vapply(inputs,function(x)identical(x$label,label),logical(1)))
    if(!length(i)){inputs[[length(inputs)+1L]]<-list(fun=fun,first=first,label=label);i<-length(inputs)}
    input_of[[fun]]<-c(input_of[[fun]],i)
  }
  branches<-list();combos<-list();outs<-rep(list(list(combo=0L,owner="",indices=integer())),length(outputs))
  find<-function(list,label)which(vapply(list,function(x)identical(x$label,label),logical(1)))
  for(k in network) {
    index<-real(outputs[[k]]$indices);fun<-outputs[[k]]$fun
    owner<-if(length(at(index,sites[3])))sites[3] else if(length(at(index,sites[2])))sites[2] else sites[1]
    bpre<-if(owner==sites[3])at(index,sites[2]) else integer()
    apre<-if(owner!=sites[1])at(index,sites[1]) else integer()
    label<-paste(paste(fun,collapse="+"),paste(bpre,collapse=","),paste(apre,collapse=","),sep="/")
    c<-find(combos,label)
    if(!length(c)) {
      members<-integer();functions<-character()
      for(f in fun)for(g in seq_len(ceiling(series[[f]]$rank[1]/positions))) {
        nodes<-(g-1L)*positions+seq_len(positions);nodes[nodes>series[[f]]$rank[1]]<-NA_integer_
        bl<-paste(source(f,sites[2]),paste(input_of[[f]],collapse=","),g,paste(bpre,collapse=","),sep="/");b<-find(branches,bl)
        if(!length(b)){branches[[length(branches)+1L]]<-list(label=bl,fun=f,m=g,nodes=nodes,pre=bpre,inputs=input_of[[f]]);b<-length(branches)}
        members<-c(members,b);functions<-c(functions,f)
      }
      combos[[length(combos)+1L]]<-list(label=label,fun=fun,functions=functions,pre=apre,branches=members,send=character());c<-length(combos)
    }
    if(owner!=sites[1])combos[[c]]$send<-unique(c(combos[[c]]$send,owner))
    outs[[k]]<-list(combo=c,owner=owner,indices=at(index,owner))
  }
  groups<-list()
  for(c in seq_along(combos))for(owner in sites) {
    selected<-which(vapply(outs,function(o)o$combo==c&&o$owner==owner,logical(1)))
    if(length(selected))for(start in seq.int(1L,length(selected),by=16L))
      groups[[length(groups)+1L]]<-list(combo=c,owner=owner,outputs=selected[seq.int(start,min(start+15L,length(selected)))])
  }
  product<-function(indices,rows){z<-rep(1,length(rows));for(i in indices)z<-z*v$x[[i]][rows];z}
  L<-function(fun)as.integer(series[[fun]]$rank[2])
  # Factor values on slot indices (person, inner term); terms beyond a
  # function's inner rank are zero.
  input_factor<-function(i,slots){fun<-inputs[[i]]$fun;p<-person(slots);l<-inputs[[i]]$first+inner(slots)-1L;out<-numeric(length(slots))
    ok<-l<=L(fun);out[ok]<-factors[[fun]]$value[cbind(p[ok],l[ok])];out}
  branch_weights<-function(b,slots){br<-branches[[b]];p<-person(slots);m<-br$nodes[position(slots)]
    q<-product(br$pre,p)
    lapply(br$inputs,function(i) {
      l<-inputs[[i]]$first+inner(slots)-1L;out<-numeric(length(slots));ok<-l<=L(br$fun)&!is.na(m)
      out[ok]<-factors[[br$fun]]$value[cbind(p[ok],(m[ok]-1L)*L(br$fun)+l[ok])]*q[ok];out
    })}
  combo_weights<-function(c,slots){co<-combos[[c]];p<-person(slots);q<-product(co$pre,p);j<-position(slots)
    lapply(seq_along(co$branches),function(t){br<-branches[[co$branches[t]]];m<-br$nodes[j];out<-numeric(length(slots));ok<-!is.na(m)
      out[ok]<-factors[[co$functions[t]]]$value[cbind(p[ok],m[ok])]*q[ok];out})}
  evaluate<-function(k,slots)product(outs[[k]]$indices,person(slots))
  # Each original factor column is scanned once per distinct pre-product.
  # Slot padding and repeated node positions contain no additional values.
  tops<-function(value,pre=integer()) {
    out<-numeric(ncol(value))
    for(start in seq.int(1L,parent$n,by=8192L)) {
      rows<-seq.int(start,min(start+8191L,parent$n));q<-product(pre,rows)
      out<-pmax(out,vapply(seq_len(ncol(value)),function(k)max(abs(value[rows,k]*q)),numeric(1)))
    }
    if(any(!is.finite(out)))stop("A protected-row normalization exceeds numerical range",call.=FALSE)
    out
  }
  dyadic<-function(top) {
    z<-ifelse(top==0,0,2^ceiling(log2(top)));z[z<top]<-2*z[z<top]
    if(any(!is.finite(z)))stop("A protected-row normalization exceeds numerical range",call.=FALSE)
    z
  }
  scale<-function(top){z<-max(dyadic(top));if(z==0)1 else z}
  input_top<-if(site==sites[3])lapply(factors[kinds],function(f)tops(f$value)) else NULL
  input_scale<-if(site==sites[3])scale(unlist(input_top)) else 1
  family_of<-vapply(branches,function(b)paste(b$fun,paste(b$pre,collapse=","),sep="/"),character(1))
  family_top<-setNames(lapply(unique(family_of),function(f) {
    br<-branches[[match(f,family_of)]]
    if(site==sites[2])tops(factors[[br$fun]]$value,br$pre) else 1
  }),unique(family_of))
  family_scale<-vapply(family_top,scale,numeric(1))
  branch_scales<-unname(family_scale[family_of])
  # All branches summed by a combo must use the same normalization. Propagate
  # the largest dyadic scale across connected combos without changing values.
  repeat {
    previous<-branch_scales
    for(co in combos)branch_scales[co$branches]<-max(branch_scales[co$branches])
    if(identical(previous,branch_scales))break
  }
  combo_top<-lapply(combos,function(co)setNames(lapply(co$fun,function(fun)
    if(site==sites[1])tops(factors[[fun]]$value,co$pre) else 1),co$fun))
  combo_scales<-vapply(combo_top,function(top)scale(unlist(top)),numeric(1))
  output_scales<-vapply(outs,function(o)if(o$owner==site) {
    top<-0
    for(start in seq.int(1L,parent$n,by=8192L))
      top<-max(top,abs(product(o$indices,seq.int(start,min(start+8191L,parent$n)))))
    scale(top)
  } else 1,numeric(1))
  input_bands<-lapply(inputs,function(i) {
    if(site!=sites[3])return(rep(1,S))
    l<-i$first+seq_len(S)-1L;z<-numeric(S);ok<-l<=L(i$fun)
    z[ok]<-dyadic(input_top[[i$fun]][l[ok]])/input_scale;z
  })
  # Node-major, then input-major, then inner slot. This is also the order in
  # which the client charges each product in the quantization certificate.
  branch_node_bands<-lapply(seq_along(branches),function(b) {
    br<-branches[[b]]
    if(site!=sites[2])return(rep(1,S*positions*length(br$inputs)))
    top<-family_top[[family_of[b]]]
    unlist(lapply(br$nodes,function(m)unlist(lapply(br$inputs,function(i) {
      l<-inputs[[i]]$first+seq_len(S)-1L;z<-numeric(S);ok<-l<=L(br$fun)&!is.na(m)
      z[ok]<-dyadic(top[(m-1L)*L(br$fun)+l[ok]])/branch_scales[b];z
    }))),use.names=FALSE)
  })
  branch_bands<-lapply(branch_node_bands,function(z)apply(matrix(z,ncol=positions),1,max))
  combo_node_bands<-lapply(seq_along(combos),function(c)lapply(seq_along(combos[[c]]$branches),function(t) {
    b<-combos[[c]]$branches[t]
    if(site!=sites[1])return(rep(1,positions))
    m<-branches[[b]]$nodes;z<-numeric(positions);ok<-!is.na(m)
    z[ok]<-dyadic(combo_top[[c]][[combos[[c]]$functions[t]]][m[ok]])/combo_scales[c];z
  }))
  combo_bands<-lapply(combo_node_bands,function(x)vapply(x,max,numeric(1)))
  state<-new.env(parent=emptyenv());state$id<-request$model;state$n<-parent$n;state$alignment<-parent$alignment
  state$plan<-parent$plan;state$plan$keys<-state$plan$keys[sites]
  state$plan$pass<-request;state$plan$pass$parent<-parent$id
  state$site<-site;.model_inherit_admission(parent,state)
  state$row_three<-TRUE;state$row_groups<-groups;state$row_branches<-branches;state$row_combos<-combos;state$row_outputs<-outs
  state$row_inputs<-inputs;state$row_factor<-input_factor;state$row_combine<-branch_weights;state$row_combine2<-combo_weights
  state$row_evaluate<-evaluate;state$row_input_scale<-input_scale;state$row_branch_scales<-branch_scales
  state$row_combo_scales<-combo_scales;state$row_output_scales<-output_scales
  state$row_block<-0L;state$row_input<-0L;state$row_branch<-1L;state$row_combo<-1L;state$row_total<-total
  key<-function(s)state$plan$keys[[s]]
  state$row_graph<-list(Packed=FALSE,PackedOwner="",Inputs=length(inputs),
    Branches=lapply(branches,function(b)list(Inputs=as.list(b$inputs-1L),Send=TRUE)),
    Outputs=lapply(groups,function(g)list(Branch=g$combo-1L,Owner=key(g$owner),Totals=as.list(paste0("total",g$outputs)))),
    Root="",Joint=FALSE,Combos=lapply(combos,function(c)list(Branches=as.list(c$branches-1L),Send=lapply(c$send,key))),Slots=width)
  if(isTRUE(request$adaptive_outputs))state$row_graph$AdaptiveOutputs<-TRUE
  .dsvert_guard_matrix_release(if(private)parent$eligible else state$n,state$plan$parameters)
  if(length(local_values)) {
    counts<-c(unlist(lapply(parent$private_counts,function(z)z[-1])),parent$category_counts,parent$derived_counts)
    if(any(counts>0&counts<.dsvert_disclosure_settings()$nfilter.tab))stop("Model refused: nfilter.tab",call.=FALSE)
  }
  constant_factors<-NULL
  if(identical(parent$family,"negative.binomial")&&identical(request$kind,"score")&&
     !length(multipliers)&&
     !is.null(parent$plan$offsets)&&!length(parent$plan$offsets)&&is.null(parent$plan$weight)&&
     !length(cols[[1L]]$factors)&&all(as.numeric(unlist(request$coefficients))[-1L]==0)&&!.model_private_cohort(parent)) {
    # These factors are functions only of public coefficients and theta: every
    # predictor contribution except the intercept is identically zero. No
    # response multiplier or row-dependent factor is returned.
    constant_factors<-lapply(factors[c("mean","softplus")],function(f)as.list(f$value[1L,]))
  }
  storage$.models[[state$id]]<-state
  list(three=TRUE,site_order=as.list(sites),duplicates=duplicates,local_values=local_values,local_errors=local_errors,constant_factors=constant_factors,groups=groups,branches=lapply(branches,function(b)list(fun=b$fun,m=b$m,inputs=as.list(b$inputs))),
    combos=lapply(combos,function(c)list(fun=c$fun,branches=as.list(c$branches),send=as.list(c$send))),inputs=length(inputs),
    input_scale=input_scale,branch_scales=as.list(branch_scales),combo_scales=as.list(combo_scales),output_scales=as.list(output_scales),
    input_bands=lapply(input_bands,as.list),branch_bands=lapply(branch_bands,as.list),combo_bands=lapply(combo_bands,as.list),positions=positions,
    branch_node_bands=lapply(branch_node_bands,as.list),combo_node_bands=lapply(combo_node_bands,function(x)lapply(x,as.list)),
    function_error=lapply(factors,function(f)as.list(f$error)),function_amplitude=lapply(factors,function(f)as.list(f$amplitude)),
    approximation=as.list(approximation),predictor_error=as.list(prepared$predictor_error),ranks=lapply(series,function(z)as.list(z$rank)),slots=width)
}
