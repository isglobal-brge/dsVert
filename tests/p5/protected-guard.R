# Synthetic owner input preparation only. No inverse or leverage feeds H3-H6.
source("tests/p5/exact-guard-reference.R")
p5_budget <- function(n,p,m=2L,k=3L) {
  eps <- p*2^-30;B <- p*2^16
  fz <- ceiling(13+log2(B*n*p/(1-eps))/2)
  list(fz=fz,d0=sqrt(B/(1-eps))*sqrt(n*p)*2^(-fz-1),
       dQ=64*.Machine$double.eps*p,d1=sqrt(m*B/(1-eps))*eps,d2=if(m==3L)3*sqrt(p*m)*2^-40 else sqrt(p*m)*2^-40)
}
p5_protected_request <- function(parts,name,rhos=c(1,4),k=3L,intercept=TRUE,eligible=NULL) {
 d<-p5_exact_prepare(parts,k=k,intercept=intercept,eligible=eligible)
 # This fixture uses aligned, frozen owner inputs; eligibility preparation is
 # an observer operation and is not evidence of protected private eligibility.
 p<-ncol(d$Z);n<-nrow(d$Z);b<-p5_budget(n,p,d$owners,k)
 widths<-vapply(seq_along(parts),function(o) {
   x<-as.matrix(parts[[o]])
   if(intercept) {if(o==1L)x<-cbind(1,x) else x<-sweep(x,2,colMeans(x),"-")}
   qr(x,tol=1e-7)$rank
 },integer(1))
 numeric<-p5_exact_numeric(d)
 list(Name=name,Owners=d$owners,K=k,Fz=b$fz,
   NumericalPass=as.list(vapply(rhos,function(rho)p5_exact_decision(numeric,rho)$pass,logical(1))),
   Reference=list(condition=numeric$condition,top=numeric$top,pooled_top=d$pooled_top),
   Z=lapply(seq_len(p),function(j)round(d$Z[,j]*2^b$fz)),
   ColumnOwners=rep(seq_along(parts)-1L,widths),Rhos=as.list(as.character(rhos)),
   LocalPass=as.list(vapply(rhos,function(rho)all(rho*d$local<.9),logical(1))),
   ExactPass=as.list(vapply(rhos,function(rho)is.finite(d$pooled_top)&&rho*d$pooled_top<.9,logical(1))))
}
