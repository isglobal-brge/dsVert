# An exact affine change of the stored binary64 design. Powers of two scale
# without rounding. TwoSum checks the subtraction before a shift is used;
# if necessary the local mean is rounded to a coarser dyadic number. A zero
# shift always works. Thus transforming the design adds no data error.
.model_coordinates <- function(x,center=TRUE) {
  shift<-if(center)mean(x) else 0
  exact<-function(a) {
    d<-x-a;z<-d-x
    all(is.finite(d))&&all((x-(d-z))+(-a-z)==0)
  }
  if(!exact(shift)) {
    exponent<-floor(log2(abs(shift)))
    for(bits in 51:0) {
      unit<-2^(exponent-bits);candidate<-round(shift/unit)*unit
      if(is.finite(candidate)&&exact(candidate)){shift<-candidate;break}
    }
    if(!exact(shift))shift<-0
  }
  d<-x-shift;top<-max(abs(d))
  rms<-if(top==0)0 else top*sqrt(mean((d/top)^2))
  scale<-if(rms==0)1 else 2^ceiling(log2(rms))
  if(!is.finite(scale)||scale==0||any(!is.finite(d/scale))||any((d/scale)*scale!=d))scale<-1
  list(center=shift,scale=scale,value=d/scale)
}

.model_coordinate_plan <- function(state,terms) {
  p<-state$plan;out<-list()
  if(is.null(p$normalize)||identical(p$normalize,FALSE))return(out)
  response<-attr(terms,"response");intercept<-attr(terms,"intercept")==1L
  local<-list()
  for(i in seq_along(p$columns)) {
    col<-p$columns[[i]]
    eligible<-col$site!="joint"&&is.null(col$components)&&
      (i>response||p$normalize%in%c("moments","all"))
    # Group indicators and random-effect product columns retain their meaning.
    if(grepl("groups\\(",col$name))eligible<-FALSE
    if(!eligible)next
    id<-paste0("coordinate",i)
    if(col$site==state$site) {
      x<-rep(1,state$n)
      for(f in col$factors)x<-x*state$expressions[[f$id]][[if(f$code==1L)"one" else "two"]][,f$column]
      local[[col$name]]<-x
      active<-if(is.null(state$mask))rep(TRUE,state$n) else state$mask
      # These constants are local mean/SD summaries: apply the same local
      # subset and model guards before releasing them, including private cohorts.
      .dsvert_guard_matrix_release(sum(active),p$parameters)
      coordinate<-.model_coordinates(x[active],center=intercept)
      value<-numeric(state$n);value[active]<-coordinate$value
      state$expressions[[id]]<-list(one=matrix(value,ncol=1L),two=matrix(value,ncol=1L))
      out[[as.character(i)]]<-list(center=coordinate$center,scale=coordinate$scale)
    }
    p$columns[[i]]$factors<-list(list(id=id,site=col$site,code=1L,column=1L))
  }
  if(length(local)).model_guard_products(state,local)
  state$plan<-p
  out
}
