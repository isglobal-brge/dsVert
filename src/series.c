#include <R.h>
#include <Rinternals.h>
#include <R_ext/Rdynload.h>
#include <R_ext/Utils.h>
#include <mpfr.h>
#include <stdint.h>
#include <math.h>
#include <float.h>

static mpfr_t *values(size_t n, mpfr_prec_t p) {
  mpfr_t *v = R_Calloc(n, mpfr_t);
  for (size_t i=0;i<n;i++) mpfr_init2(v[i],p);
  return v;
}
static void release(mpfr_t *v,size_t n) {
  for(size_t i=0;i<n;i++)mpfr_clear(v[i]);
  R_Free(v);
}
static void transform(mpfr_t *d,int n,mpfr_t pi,mpfr_t tmp) {
  if(n==1){mpfr_set_ui(d[0],1,MPFR_RNDN);return;}
  for(int j=0;j<n;j++)for(int i=0;i<n;i++) {
    mpfr_mul_ui(tmp,pi,(unsigned long)i*j,MPFR_RNDN);
    mpfr_div_ui(tmp,tmp,n-1,MPFR_RNDN);
    mpfr_cos(d[j+(size_t)i*n],tmp,MPFR_RNDN);
    mpfr_mul_ui(d[j+(size_t)i*n],d[j+(size_t)i*n],2,MPFR_RNDN);
    mpfr_div_ui(d[j+(size_t)i*n],d[j+(size_t)i*n],n-1,MPFR_RNDN);
    if(i==0||i==n-1)mpfr_div_2ui(d[j+(size_t)i*n],d[j+(size_t)i*n],1,MPFR_RNDN);
    if(j==0||j==n-1)mpfr_div_2ui(d[j+(size_t)i*n],d[j+(size_t)i*n],1,MPFR_RNDN);
  }
}
typedef struct {
  SEXP radii;
  int na,nb,kind,precision,initialized;
  mpfr_t scalar[6];
  mpfr_t *a,*b,*da,*db,*z,*middle;
} series_context;
static void clean_series(void *data,Rboolean jump) {
  series_context *c=data;
  if(c->a)release(c->a,c->na);if(c->b)release(c->b,c->nb);
  if(c->da)release(c->da,(size_t)c->na*c->na);if(c->db)release(c->db,(size_t)c->nb*c->nb);
  if(c->z)release(c->z,(size_t)c->na*c->nb);if(c->middle)release(c->middle,(size_t)c->na*c->nb);
  if(c->initialized)for(int i=0;i<6;i++)mpfr_clear(c->scalar[i]);
}
static SEXP compute_series(void *data) {
  series_context *context=data;SEXP radii=context->radii;
  int na=context->na,nb=context->nb,kind=context->kind,precision=context->precision;
  size_t count=(size_t)na*nb;
  mpfr_ptr pi=context->scalar[0],tmp=context->scalar[1],other=context->scalar[2],sum=context->scalar[3],product=context->scalar[4],rounding=context->scalar[5];
  mpfr_inits2(precision,pi,tmp,other,sum,product,rounding,(mpfr_ptr)0);
  context->initialized=1;
  mpfr_const_pi(pi,MPFR_RNDN);mpfr_set_zero(rounding,0);
  mpfr_t *a=context->a=values(na,precision),*b=context->b=values(nb,precision);
  mpfr_t *da=context->da=values((size_t)na*na,precision),*db=context->db=values((size_t)nb*nb,precision);
  mpfr_t *z=context->z=values(count,precision),*middle=context->middle=values(count,precision);
  for(int side=0;side<2;side++) {
    int n=side==0?na:nb;mpfr_t *node=side==0?a:b;
    for(int i=0;i<n;i++) {
      if(n==1)mpfr_set_zero(node[i],0);else {
        mpfr_mul_ui(tmp,pi,i,MPFR_RNDN);mpfr_div_ui(tmp,tmp,n-1,MPFR_RNDN);
        mpfr_cos(node[i],tmp,MPFR_RNDN);mpfr_mul_d(node[i],node[i],REAL(radii)[side],MPFR_RNDN);
      }
    }
  }
  transform(da,na,pi,tmp);transform(db,nb,pi,tmp);
  for(int j=0;j<nb;j++)for(int i=0;i<na;i++) {
    if(((size_t)j*na+i)%4096==0)R_CheckUserInterrupt();
    mpfr_add(tmp,a[i],b[j],MPFR_RNDN);
    mpfr_abs(other,tmp,MPFR_RNDN);mpfr_neg(other,other,MPFR_RNDN);mpfr_exp(other,other,MPFR_RNDN);
    mpfr_t *value=&z[i+(size_t)j*na];
    if(kind>=3) {
      /* Complementary log-log, with u=exp(t): kind 3 is u/expm1(u) (the event
         score), kind 4 u^2/expm1(u) (Fisher information), kind 5
         -log(1-exp(-u)) (the event term of the negative log-likelihood) and
         kind 6 u((u-1)e^u+1)/expm1(u)^2 (the event rows' observed
         information), evaluated as m(u-1+m) with m=u/expm1(u). For small u
         the sum u-1+m cancels, but its absolute error stays near 2^-precision
         and the product keeps it there. */
      mpfr_exp(other,tmp,MPFR_RNDN);
      if(kind==6) {
        mpfr_expm1(sum,other,MPFR_RNDN);mpfr_div(*value,other,sum,MPFR_RNDN);
        mpfr_sub_ui(tmp,other,1,MPFR_RNDN);mpfr_add(tmp,tmp,*value,MPFR_RNDN);
        mpfr_mul(*value,*value,tmp,MPFR_RNDN);
      } else if(kind==5) {
        if(mpfr_cmp_ui(other,1)>0) {
          mpfr_neg(sum,other,MPFR_RNDN);mpfr_exp(sum,sum,MPFR_RNDN);mpfr_neg(sum,sum,MPFR_RNDN);
          mpfr_log1p(*value,sum,MPFR_RNDN);
        } else {
          mpfr_neg(sum,other,MPFR_RNDN);mpfr_expm1(sum,sum,MPFR_RNDN);mpfr_neg(sum,sum,MPFR_RNDN);
          mpfr_log(*value,sum,MPFR_RNDN);
        }
        mpfr_neg(*value,*value,MPFR_RNDN);
      } else {
        mpfr_expm1(sum,other,MPFR_RNDN);mpfr_div(*value,other,sum,MPFR_RNDN);
        if(kind==4)mpfr_mul(*value,*value,other,MPFR_RNDN);
      }
    } else if(kind==2) {
      mpfr_log1p(*value,other,MPFR_RNDN);
      if(mpfr_sgn(tmp)>0)mpfr_add(*value,*value,tmp,MPFR_RNDN);
    } else if(kind==1) {
      mpfr_add_ui(sum,other,1,MPFR_RNDN);mpfr_sqr(sum,sum,MPFR_RNDN);mpfr_div(*value,other,sum,MPFR_RNDN);
    } else {
      mpfr_add_ui(sum,other,1,MPFR_RNDN);
      if(mpfr_sgn(tmp)<0)mpfr_div(*value,other,sum,MPFR_RNDN);else mpfr_ui_div(*value,1,sum,MPFR_RNDN);
    }
  }
  for(int j=0;j<nb;j++)for(int i=0;i<na;i++) {
    if(((size_t)j*na+i)%4096==0)R_CheckUserInterrupt();
    mpfr_set_zero(sum,0);
    for(int k=0;k<na;k++) {mpfr_mul(product,da[i+(size_t)k*na],z[k+(size_t)j*na],MPFR_RNDN);mpfr_add(sum,sum,product,MPFR_RNDN);}
    mpfr_set(middle[i+(size_t)j*na],sum,MPFR_RNDN);
  }
  int chunks=(precision+52)/53;
  SEXP result=PROTECT(allocVector(VECSXP,2));SEXP parts=PROTECT(allocVector(VECSXP,chunks));
  for(int k=0;k<chunks;k++)SET_VECTOR_ELT(parts,k,allocMatrix(REALSXP,na,nb));
  for(int j=0;j<nb;j++)for(int i=0;i<na;i++) {
    if(((size_t)j*na+i)%4096==0)R_CheckUserInterrupt();
    mpfr_set_zero(sum,0);
    for(int k=0;k<nb;k++){mpfr_mul(product,middle[i+(size_t)k*na],db[j+(size_t)k*nb],MPFR_RNDN);mpfr_add(sum,sum,product,MPFR_RNDN);}
    for(int k=0;k<chunks;k++) {
      double value=mpfr_get_d(sum,MPFR_RNDN);REAL(VECTOR_ELT(parts,k))[i+(size_t)j*na]=value;
      mpfr_set_d(tmp,value,MPFR_RNDN);mpfr_sub(sum,sum,tmp,MPFR_RNDN);
    }
    mpfr_abs(tmp,sum,MPFR_RNDN);mpfr_add(rounding,rounding,tmp,MPFR_RNDU);
  }
  SET_VECTOR_ELT(result,0,parts);SET_VECTOR_ELT(result,1,ScalarReal(mpfr_get_d(rounding,MPFR_RNDU)));
  UNPROTECT(2);return result;
}
SEXP dsvert_chebyshev(SEXP radii,SEXP degrees,SEXP kind_,SEXP precision_) {
  if(TYPEOF(radii)!=REALSXP||XLENGTH(radii)!=2||TYPEOF(degrees)!=INTSXP||XLENGTH(degrees)!=2)
    error("Invalid series dimensions");
  int na=INTEGER(degrees)[0]+1,nb=INTEGER(degrees)[1]+1,kind=asInteger(kind_);
  int precision=asInteger(precision_);
  if(na<1||nb<1||precision<64||kind<0||kind>6||!R_FINITE(REAL(radii)[0])||!R_FINITE(REAL(radii)[1]))error("Invalid series arguments");
  size_t count=(size_t)na*nb;
  if(count>R_XLEN_T_MAX/sizeof(mpfr_t))error("Series allocation exceeds the address space");
  series_context context={0};context.radii=radii;context.na=na;context.nb=nb;context.kind=kind;context.precision=precision;
  return R_UnwindProtect(compute_series,&context,clean_series,&context,NULL);
}
static SEXP series_residual(SEXP coefficients,SEXP a,SEXP b,SEXP precision_,int matrix) {
  if(TYPEOF(coefficients)!=VECSXP||XLENGTH(coefficients)<1||TYPEOF(a)!=REALSXP||TYPEOF(b)!=REALSXP||!isMatrix(a)||!isMatrix(b))error("Invalid series matrices");
  SEXP first=VECTOR_ELT(coefficients,0);
  if(TYPEOF(first)!=REALSXP||!isMatrix(first))error("Invalid coefficient matrix");
  int na=nrows(first),nb=ncols(first),rank=ncols(a),precision=asInteger(precision_);
  for(R_xlen_t part=0;part<XLENGTH(coefficients);part++) {
    SEXP c=VECTOR_ELT(coefficients,part);
    if(TYPEOF(c)!=REALSXP||!isMatrix(c)||nrows(c)!=na||ncols(c)!=nb)error("Invalid coefficient matrix dimensions");
  }
  if(nrows(a)!=na||nrows(b)!=nb||ncols(b)!=rank||precision<128)error("Invalid series factor dimensions");
  SEXP result=PROTECT(matrix?allocMatrix(REALSXP,na,nb):allocVector(REALSXP,1));
  mpfr_t lo,hi,x,y,product,total,entry;
  mpfr_inits2(precision,lo,hi,x,y,product,total,entry,(mpfr_ptr)0);mpfr_set_zero(total,0);
  for(int j=0;j<nb;j++)for(int i=0;i<na;i++) {
    mpfr_set_zero(lo,0);mpfr_set_zero(hi,0);
    for(R_xlen_t part=0;part<XLENGTH(coefficients);part++) {
      mpfr_set_d(x,REAL(VECTOR_ELT(coefficients,part))[i+(size_t)j*na],MPFR_RNDN);
      mpfr_add(lo,lo,x,MPFR_RNDD);mpfr_add(hi,hi,x,MPFR_RNDU);
    }
    for(int k=0;k<rank;k++) {
      mpfr_set_d(x,REAL(a)[i+(size_t)k*na],MPFR_RNDN);mpfr_set_d(y,REAL(b)[j+(size_t)k*nb],MPFR_RNDN);
      mpfr_mul(product,x,y,MPFR_RNDN); /* exact: at most 106 significand bits */
      mpfr_sub(lo,lo,product,MPFR_RNDD);mpfr_sub(hi,hi,product,MPFR_RNDU);
    }
    if(matrix) {
      mpfr_add(entry,lo,hi,MPFR_RNDN);mpfr_div_2ui(entry,entry,1,MPFR_RNDN);
      REAL(result)[i+(size_t)j*na]=mpfr_get_d(entry,MPFR_RNDN);
    } else {
      mpfr_abs(lo,lo,MPFR_RNDN);mpfr_abs(hi,hi,MPFR_RNDN);mpfr_max(entry,lo,hi,MPFR_RNDN);mpfr_add(total,total,entry,MPFR_RNDU);
    }
  }
  if(!matrix)REAL(result)[0]=mpfr_get_d(total,MPFR_RNDU);
  mpfr_clears(lo,hi,x,y,product,total,entry,(mpfr_ptr)0);UNPROTECT(1);return result;
}
SEXP dsvert_series_residual(SEXP coefficients,SEXP a,SEXP b,SEXP precision_) {
  return series_residual(coefficients,a,b,precision_,0);
}
/* A candidate correction only. The original directed scalar check remains the
   sole acceptance test for the combined factors. */
SEXP dsvert_series_remainder(SEXP coefficients,SEXP a,SEXP b,SEXP precision_) {
  return series_residual(coefficients,a,b,precision_,1);
}
/* Directed upper bound for the full tensor interpolation rectangle. */
SEXP dsvert_series_bound(SEXP radii,SEXP degrees,SEXP kind_) {
  int kind=asInteger(kind_);
  if(TYPEOF(radii)!=REALSXP||XLENGTH(radii)!=2||TYPEOF(degrees)!=INTSXP||XLENGTH(degrees)!=2)error("Invalid interpolation bound");
  mpfr_t pi,upper_pi,r,lr,tmp,magnitude,tail,total,denom;
  mpfr_inits2(192,pi,upper_pi,r,lr,tmp,magnitude,tail,total,denom,(mpfr_ptr)0);
  mpfr_const_pi(pi,MPFR_RNDD);mpfr_const_pi(upper_pi,MPFR_RNDU);
  if(kind<0||kind>6)error("Invalid interpolation kind");
  mpfr_set_ui(magnitude,1,MPFR_RNDN);
  /* On the ellipses |Im t| <= pi/4, so u=exp(t) has |arg u| <= pi/4 and
     Re u >= |u|/sqrt(2). Then |exp(u)-1| >= exp(Re u)-1, and for |u| <= 1/2
     |exp(u)-1| >= 2|u|+1-exp(|u|): u/expm1(u) and u^2/expm1(u) stay below
     1.43 (|u|<=1/2), 1/(exp(1/(2 sqrt 2))-1) < 2.36 (|u| in [1/2,1]) and 1.3
     (|u|>=1). For |u|<=1, -log(1-exp(-u)) = -t - log(psi(u)) with
     |psi-1| <= e-2, so |log psi| <= log(1/(3-e)) + asin(e-2) < 2.07, and
     |t| <= sum sqrt(R^2+(pi/8)^2) + pi/4; for |u|>=1 it is below 0.68. */
  if(kind==3||kind==4)mpfr_set_d(magnitude,2.4,MPFR_RNDU);
  /* Kind 6 is i-m+m^2 with m=u/expm1(u) and i=u^2/expm1(u), since
     (u-1)e^u+1=(u-1)expm1(u)+u: |i|+|m|(|m|+1) <= 2.4+2.4*3.4 = 10.56. */
  if(kind==6)mpfr_set_d(magnitude,10.6,MPFR_RNDU);
  if(kind==5) {
    mpfr_set_d(magnitude,2.1,MPFR_RNDU);mpfr_div_2ui(tmp,upper_pi,2,MPFR_RNDU);mpfr_add(magnitude,magnitude,tmp,MPFR_RNDU);
    for(int i=0;i<2;i++)if(REAL(radii)[i]>0) {
      mpfr_set_d(r,REAL(radii)[i],MPFR_RNDN);mpfr_sqr(r,r,MPFR_RNDU);
      mpfr_div_ui(tmp,upper_pi,8,MPFR_RNDU);mpfr_sqr(tmp,tmp,MPFR_RNDU);mpfr_add(tmp,tmp,r,MPFR_RNDU);
      mpfr_sqrt(tmp,tmp,MPFR_RNDU);mpfr_add(magnitude,magnitude,tmp,MPFR_RNDU);
    }
  }
  if(kind==2) {
    mpfr_set_ui(magnitude,2,MPFR_RNDN);mpfr_log(magnitude,magnitude,MPFR_RNDU);
    mpfr_div_2ui(tmp,upper_pi,1,MPFR_RNDU);mpfr_add(magnitude,magnitude,tmp,MPFR_RNDU);
    for(int i=0;i<2;i++)if(REAL(radii)[i]>0) {
      mpfr_set_d(r,REAL(radii)[i],MPFR_RNDN);mpfr_sqr(r,r,MPFR_RNDU);
      mpfr_div_ui(tmp,upper_pi,8,MPFR_RNDU);mpfr_sqr(tmp,tmp,MPFR_RNDU);mpfr_add(tmp,tmp,r,MPFR_RNDU);
      mpfr_sqrt(tmp,tmp,MPFR_RNDU);mpfr_add(magnitude,magnitude,tmp,MPFR_RNDU);
    }
  }
  mpfr_set_zero(total,0);
  for(int i=0;i<2;i++)if(REAL(radii)[i]>0) {
    mpfr_set_d(r,REAL(radii)[i],MPFR_RNDN);mpfr_mul_ui(r,r,8,MPFR_RNDN);
    mpfr_div(lr,pi,r,MPFR_RNDD);mpfr_asinh(lr,lr,MPFR_RNDD);
    mpfr_mul_si(tmp,lr,-INTEGER(degrees)[i],MPFR_RNDU);mpfr_exp(tail,tmp,MPFR_RNDU);
    mpfr_mul(tail,tail,magnitude,MPFR_RNDU);mpfr_mul_ui(tail,tail,4,MPFR_RNDU);
    mpfr_expm1(denom,lr,MPFR_RNDD);mpfr_div(tail,tail,denom,MPFR_RNDU);
    if(i==1&&INTEGER(degrees)[0]>0)mpfr_mul_ui(tail,tail,2*((unsigned long)INTEGER(degrees)[0]+1),MPFR_RNDU);
    mpfr_add(total,total,tail,MPFR_RNDU);
  }
  double bound=mpfr_get_d(total,MPFR_RNDU),m=mpfr_get_d(magnitude,MPFR_RNDU);
  mpfr_clears(pi,upper_pi,r,lr,tmp,magnitude,tail,total,denom,(mpfr_ptr)0);
  SEXP result=PROTECT(allocVector(REALSXP,2));REAL(result)[0]=bound;REAL(result)[1]=m;UNPROTECT(1);return result;
}
/* A recurrence residual at position k contributes T_k(x) to the final
   Clenshaw value. On [-1,1], summing absolute local rounding residuals is
   therefore an enclosure, including cancellation near a root. Only accept
   the extended-precision result when that enclosure, plus conversion, fits
   inside one binary64 epsilon times the returned magnitude. */
static int series_extended(const double *co,R_xlen_t degree,long double input,long double input_error,double *result) {
#if LDBL_MANT_DIG > DBL_MANT_DIG && FLT_RADIX == 2
  long double x=input,a=0,b=0,bound=0,eps=LDBL_EPSILON;
  if(input_error>0) {
    /* On [-1,1], |T'_k| <= k^2. The normalized MPFR argument and its
       extended conversion both lie in that interval. Charge their distance
       before the usual recurrence-residual enclosure. */
    for(R_xlen_t k=1;k<=degree;k++) {
      long double term=(long double)k*k*fabsl((long double)co[k])*input_error;
      bound=(bound+term)*(1+8*eps)+16*LDBL_MIN;
    }
  }
  for(R_xlen_t k=degree;k>0;k--) {
    long double product=(2*x)*a,difference=product-b,next=difference+co[k];
    long double local=eps*(fabsl(product)+fabsl(difference)+fabsl(next));
    bound=(bound+local)*(1+8*eps)+16*LDBL_MIN;
    b=a;a=next;
  }
  long double product=x*a,difference=product-b,value=difference+co[0];
  long double local=eps*(fabsl(product)+fabsl(difference)+fabsl(value));
  bound=(bound+local)*(1+8*eps)+16*LDBL_MIN;
  volatile double rounded=(double)value;
  double out=rounded;
  long double error=(bound+fabsl(value-(long double)out))*(1+8*eps);
  if(isfinite(out)&&isfinite(error)&&error<=.5L*DBL_EPSILON*fabsl((long double)out)) {
    *result=out;return 1;
  }
#endif
  return 0;
}

/* Local catalogue factors: the ordinary entry evaluates at 128 bits. The
   fast entry first tries an enclosed extended-precision evaluation, and
   falls back to the same MPFR calculation when it cannot certify it. */
static SEXP series_values(SEXP input,SEXP coefficients,double shift,double span,int shifted,int fast) {
  if(TYPEOF(input)!=REALSXP||TYPEOF(coefficients)!=REALSXP||XLENGTH(coefficients)<1)
    error("Invalid local series arguments");
  R_xlen_t n=XLENGTH(input),degree=XLENGTH(coefficients)-1;
  for(R_xlen_t k=0;k<=degree;k++)if(!R_FINITE(REAL(coefficients)[k]))error("Invalid local series coefficients");
  if(shifted&&(!R_FINITE(shift)||!R_FINITE(span)||span<0))error("Invalid local series interval");
  for(R_xlen_t i=0;i<n;i++)if(!R_FINITE(REAL(input)[i])||(!shifted&&fabs(REAL(input)[i])>1))error("Local series input is outside its interval");
  SEXP result=PROTECT(allocVector(REALSXP,n));
  mpfr_t x,a,b,c,value;
  mpfr_inits2(128,x,a,b,c,value,(mpfr_ptr)0);
  mpfr_t *coefficient=values(degree+1,128);
  for(R_xlen_t k=0;k<=degree;k++)mpfr_set_d(coefficient[k],REAL(coefficients)[k],MPFR_RNDN);
  for(R_xlen_t i=0;i<n;i++) {
    if(fast&&!shifted&&series_extended(REAL(coefficients),degree,REAL(input)[i],0,&REAL(result)[i]))continue;
    mpfr_set_d(x,REAL(input)[i],MPFR_RNDN);
    if(shifted) {
      mpfr_add_d(x,x,shift,MPFR_RNDN);
      if(span>0)mpfr_div_d(x,x,span,MPFR_RNDN);else mpfr_set_zero(x,0);
    }
    if(mpfr_cmp_d(x,-1)<0||mpfr_cmp_ui(x,1)>0) {
      release(coefficient,degree+1);mpfr_clears(x,a,b,c,value,(mpfr_ptr)0);
      UNPROTECT(1);error("Local series input is outside its interval");
    }
    if(fast&&shifted) {
      long double normalized=mpfr_get_ld(x,MPFR_RNDN);
      mpfr_set_ld(a,normalized,MPFR_RNDN);
      mpfr_sub(a,a,x,MPFR_RNDA);mpfr_abs(a,a,MPFR_RNDU);
      if(series_extended(REAL(coefficients),degree,normalized,mpfr_get_ld(a,MPFR_RNDU),&REAL(result)[i]))continue;
    }
    mpfr_mul_2ui(x,x,1,MPFR_RNDN);
    mpfr_set_zero(a,0);mpfr_set_zero(b,0);
    for(R_xlen_t k=degree;k>0;k--) {
      mpfr_mul(c,x,a,MPFR_RNDN);
      mpfr_sub(c,c,b,MPFR_RNDN);mpfr_add(c,c,coefficient[k],MPFR_RNDN);
      mpfr_swap(b,a);mpfr_swap(a,c);
    }
    mpfr_div_2ui(x,x,1,MPFR_RNDN);
    mpfr_mul(value,x,a,MPFR_RNDN);mpfr_sub(value,value,b,MPFR_RNDN);
    mpfr_add(value,value,coefficient[0],MPFR_RNDN);
    REAL(result)[i]=mpfr_get_d(value,MPFR_RNDN);
  }
  release(coefficient,degree+1);
  mpfr_clears(x,a,b,c,value,(mpfr_ptr)0);UNPROTECT(1);return result;
}
SEXP dsvert_series_values(SEXP input,SEXP coefficients) {
  return series_values(input,coefficients,0,1,0,0);
}
/* Form (input + shift)/span in MPFR too. Its absolute argument error on
   [-1,1] is at most 8*2^-127. Try an enclosed extended recurrence at that
   argument; accept only within the existing binary64 conversion allowance.
   Cancellation and platforms without extended precision use the MPFR loop. */
SEXP dsvert_series_shifted_values(SEXP input,SEXP shift,SEXP span,SEXP coefficients) {
  return series_values(input,coefficients,asReal(shift),asReal(span),1,1);
}
SEXP dsvert_series_values_fast(SEXP input,SEXP coefficients) {return series_values(input,coefficients,0,1,0,1);}
/* Sum already evaluated local terms with a directed enclosure. The returned
   error includes conversion to binary64; term-formation errors stay with R. */
SEXP dsvert_sum_values(SEXP input) {
  if(TYPEOF(input)!=REALSXP)error("Invalid local sum arguments");
  mpfr_t lower,upper,absolute,x,total,delta,other;
  mpfr_inits2(128,lower,upper,absolute,x,total,delta,other,(mpfr_ptr)0);
  mpfr_set_zero(lower,0);mpfr_set_zero(upper,0);mpfr_set_zero(absolute,0);
  for(R_xlen_t i=0;i<XLENGTH(input);i++) {
    double v=REAL(input)[i];
    if(!R_FINITE(v)) {
      mpfr_clears(lower,upper,absolute,x,total,delta,other,(mpfr_ptr)0);
      error("Invalid local sum term");
    }
    mpfr_set_d(x,v,MPFR_RNDN);mpfr_add(lower,lower,x,MPFR_RNDD);mpfr_add(upper,upper,x,MPFR_RNDU);
    mpfr_abs(x,x,MPFR_RNDN);mpfr_add(absolute,absolute,x,MPFR_RNDU);
  }
  mpfr_add(total,lower,upper,MPFR_RNDN);mpfr_div_2ui(total,total,1,MPFR_RNDN);
  double value=mpfr_get_d(total,MPFR_RNDN);mpfr_set_d(total,value,MPFR_RNDN);
  mpfr_sub(delta,total,lower,MPFR_RNDU);mpfr_sub(other,upper,total,MPFR_RNDU);mpfr_max(delta,delta,other,MPFR_RNDU);
  SEXP result=PROTECT(allocVector(REALSXP,3));
  REAL(result)[0]=value;REAL(result)[1]=mpfr_get_d(delta,MPFR_RNDU);REAL(result)[2]=mpfr_get_d(absolute,MPFR_RNDU);
  mpfr_clears(lower,upper,absolute,x,total,delta,other,(mpfr_ptr)0);UNPROTECT(1);return result;
}
extern SEXP dsvert_raw_slice(SEXP,SEXP,SEXP);
/* Directed-rounding interval bounds for the slopes in t of the complementary
   log-log functions of u=exp(t) (d/dt = u d/du; E=expm1(u), e=exp(u)):
   kind 0  |d/dt u/E|   = g(u) = u h/E^2,  h=(u-1)e+1 = ue-E (increasing),
   kind 1  |d/dt u^2/E| = u^2 |k|/E^2,     k=2E-ue, k'=(1-u)e (peak at u=1),
   kind 2  |d/dt g(u)|  = u |P-Q|/E^3,     P=ueE(3+u), Q=E^2+2u^2e^2,
   g being the event rows' observed information. On a cell [a,b] the
   increasing parts are taken at the end that bounds them (numerators at b,
   denominators at a, P and Q at opposite ends) and |k| at a, b and at 1 when
   inside. Cells are log-spaced on [e^-3,e^3] and halved until each bound is at
   most the target (at most max_cells cells). Tails, proved by hand:
   u <= e^-3: g <= u (E^2-h = e(E-u) >= 0); 0 < k <= E^2/u (the quadratic
   E^2-u(2-u)E+u^2 has discriminant u^3(u-4) < 0); and since g = i-m+m^2 with
   m=u/E in (0,1), d/dt g = d/dt i + (1-2m)g, so |d/dt g| <= 2u.
   u >= e^3: E >= e/2 and h <= ue, so g <= 4u^2/e, |d/dt i| <= 4u^2(u+2)/e and
   |d/dt g| <= 4u^2(u+3)/e, all decreasing for u >= 4. Returns the largest
   bound, whether every cell met the target, and the number of cells. */
typedef struct {mpfr_t a,b,x,y,z,w,v,lo,hi,one;} slope_work;
static void exp_pair(mpfr_t lo,mpfr_t hi,mpfr_t x,int expm1) {
  if(expm1){mpfr_expm1(lo,x,MPFR_RNDD);mpfr_expm1(hi,x,MPFR_RNDU);}
  else {mpfr_exp(lo,x,MPFR_RNDD);mpfr_exp(hi,x,MPFR_RNDU);}
}
/* Upper bound of |k(x)|, k=2 expm1(x)-x exp(x), x>0 exact. */
static void k_bound(mpfr_t out,mpfr_t x,slope_work *s) {
  exp_pair(s->lo,s->hi,x,1);mpfr_mul_2ui(s->lo,s->lo,1,MPFR_RNDD);mpfr_mul_2ui(s->hi,s->hi,1,MPFR_RNDU);
  exp_pair(s->y,s->z,x,0);mpfr_mul(s->y,s->y,x,MPFR_RNDD);mpfr_mul(s->z,s->z,x,MPFR_RNDU);
  mpfr_sub(s->hi,s->hi,s->y,MPFR_RNDU);mpfr_sub(s->lo,s->lo,s->z,MPFR_RNDD);
  mpfr_abs(s->hi,s->hi,MPFR_RNDU);mpfr_abs(s->lo,s->lo,MPFR_RNDU);mpfr_max(out,s->hi,s->lo,MPFR_RNDU);
}
/* P(x) or Q(x) rounded in direction rnd (both increasing and positive). */
static void pq_bound(mpfr_t out,mpfr_t x,int p,mpfr_rnd_t rnd,slope_work *s) {
  mpfr_exp(s->y,x,rnd);mpfr_expm1(s->z,x,rnd);
  if(p) {
    mpfr_mul(out,s->y,s->z,rnd);mpfr_mul(out,out,x,rnd);mpfr_add_ui(s->w,x,3,rnd);mpfr_mul(out,out,s->w,rnd);
  } else {
    mpfr_sqr(out,s->z,rnd);mpfr_mul(s->w,x,s->y,rnd);mpfr_sqr(s->w,s->w,rnd);mpfr_mul_2ui(s->w,s->w,1,rnd);
    mpfr_add(out,out,s->w,rnd);
  }
}
static void cell_bound(mpfr_t out,int kind,slope_work *s) {
  mpfr_expm1(s->v,s->a,MPFR_RNDD); /* E(a), a lower bound of E on the cell */
  if(kind==0) {
    mpfr_exp(s->x,s->b,MPFR_RNDU);mpfr_mul(s->x,s->x,s->b,MPFR_RNDU);mpfr_expm1(s->y,s->b,MPFR_RNDD);
    mpfr_sub(s->x,s->x,s->y,MPFR_RNDU);mpfr_mul(s->x,s->x,s->b,MPFR_RNDU);
    mpfr_sqr(s->v,s->v,MPFR_RNDD);mpfr_div(out,s->x,s->v,MPFR_RNDU);
  } else if(kind==1) {
    k_bound(s->x,s->a,s);k_bound(out,s->b,s);mpfr_max(s->x,s->x,out,MPFR_RNDU);
    if(mpfr_cmp(s->a,s->one)<0&&mpfr_cmp(s->b,s->one)>0){k_bound(out,s->one,s);mpfr_max(s->x,s->x,out,MPFR_RNDU);}
    mpfr_sqr(s->y,s->b,MPFR_RNDU);mpfr_mul(s->x,s->x,s->y,MPFR_RNDU);
    mpfr_sqr(s->v,s->v,MPFR_RNDD);mpfr_div(out,s->x,s->v,MPFR_RNDU);
  } else {
    pq_bound(s->hi,s->b,1,MPFR_RNDU,s);pq_bound(s->lo,s->a,0,MPFR_RNDD,s);mpfr_sub(s->hi,s->hi,s->lo,MPFR_RNDU);
    pq_bound(s->lo,s->a,1,MPFR_RNDD,s);pq_bound(s->x,s->b,0,MPFR_RNDU,s);mpfr_sub(s->lo,s->lo,s->x,MPFR_RNDD);
    mpfr_abs(s->hi,s->hi,MPFR_RNDU);mpfr_abs(s->lo,s->lo,MPFR_RNDU);mpfr_max(s->x,s->hi,s->lo,MPFR_RNDU);
    mpfr_mul(s->x,s->x,s->b,MPFR_RNDU);mpfr_pow_ui(s->v,s->v,3,MPFR_RNDD);mpfr_div(out,s->x,s->v,MPFR_RNDU);
  }
}
SEXP dsvert_cloglog_slope(SEXP kind_,SEXP cells_,SEXP target_,SEXP limit_) {
  int kind=asInteger(kind_),cells=asInteger(cells_),limit=asInteger(limit_);double target=asReal(target_);
  if(kind<0||kind>2||cells<1||cells>100000000||limit<cells||ISNAN(target))error("Invalid slope certificate arguments");
  slope_work s;mpfr_t bound,top,cut,mid,low,high;mpfr_prec_t p=192;
  mpfr_inits2(p,s.a,s.b,s.x,s.y,s.z,s.w,s.v,s.lo,s.hi,s.one,bound,top,cut,mid,low,high,(mpfr_ptr)0);
  mpfr_set_ui(s.one,1,MPFR_RNDN);mpfr_set_zero(top,0);
  mpfr_set_si(cut,-3,MPFR_RNDN);mpfr_exp(low,cut,MPFR_RNDN);
  mpfr_set_si(cut,3,MPFR_RNDN);mpfr_exp(high,cut,MPFR_RNDN);
  /* Lower tail (0,low]: low, low and 2 low. Upper tail [high,inf): at high. */
  mpfr_mul_ui(bound,low,kind==2?2:1,MPFR_RNDU);mpfr_max(top,top,bound,MPFR_RNDU);
  mpfr_neg(s.x,high,MPFR_RNDN);mpfr_exp(s.x,s.x,MPFR_RNDU);mpfr_sqr(s.y,high,MPFR_RNDU);mpfr_mul(s.x,s.x,s.y,MPFR_RNDU);
  mpfr_mul_2ui(s.x,s.x,2,MPFR_RNDU);
  if(kind>0){mpfr_add_ui(s.y,high,kind==1?2:3,MPFR_RNDU);mpfr_mul(s.x,s.x,s.y,MPFR_RNDU);}
  mpfr_max(top,top,s.x,MPFR_RNDU);
  /* Cells, depth first, halved at the geometric midpoint. Neighbouring cells
     share their computed end points exactly, so they cover [low,high]. */
  int capacity=4096,used=0,certified=1;long processed=0,leaves=0;
  mpfr_t *stack=(mpfr_t*)R_alloc((size_t)2*capacity,sizeof(mpfr_t));
  for(int i=0;i<2*capacity;i++)mpfr_init2(stack[i],p);
  for(int j=cells-1;j>=0&&certified;j--) {
    for(int side=0;side<2;side++) {
      int index=j+side;
      if(index==0)mpfr_set(stack[side],low,MPFR_RNDN); else if(index==cells)mpfr_set(stack[side],high,MPFR_RNDN); else {
        mpfr_set_si(cut,6,MPFR_RNDN);mpfr_mul_si(cut,cut,index,MPFR_RNDN);mpfr_div_si(cut,cut,cells,MPFR_RNDN);
        mpfr_sub_ui(cut,cut,3,MPFR_RNDN);mpfr_exp(stack[side],cut,MPFR_RNDN);
      }
    }
    used=1;
    while(used>0) {
      used--;mpfr_set(s.a,stack[2*used],MPFR_RNDN);mpfr_set(s.b,stack[2*used+1],MPFR_RNDN);
      if(++processed%4096==0)R_CheckUserInterrupt();
      cell_bound(bound,kind,&s);
      if(!R_FINITE(target)||mpfr_cmp_d(bound,target)<=0){mpfr_max(top,top,bound,MPFR_RNDU);leaves++;continue;}
      mpfr_mul(mid,s.a,s.b,MPFR_RNDN);mpfr_sqrt(mid,mid,MPFR_RNDN);
      if(processed>=limit||used+2>capacity||mpfr_cmp(mid,s.a)<=0||mpfr_cmp(mid,s.b)>=0) {
        certified=0;mpfr_max(top,top,bound,MPFR_RNDU);break;
      }
      mpfr_set(stack[2*used],mid,MPFR_RNDN);mpfr_set(stack[2*used+1],s.b,MPFR_RNDN);used++;
      mpfr_set(stack[2*used],s.a,MPFR_RNDN);mpfr_set(stack[2*used+1],mid,MPFR_RNDN);used++;
    }
  }
  if(R_FINITE(target)&&mpfr_cmp_d(top,target)>0)certified=0;
  SEXP result=PROTECT(allocVector(REALSXP,3));
  REAL(result)[0]=mpfr_get_d(top,MPFR_RNDU);REAL(result)[1]=certified;REAL(result)[2]=(double)leaves;
  for(int i=0;i<2*capacity;i++)mpfr_clear(stack[i]);
  mpfr_clears(s.a,s.b,s.x,s.y,s.z,s.w,s.v,s.lo,s.hi,s.one,bound,top,cut,mid,low,high,(mpfr_ptr)0);
  UNPROTECT(1);return result;
}
/* Binary64 inputs are dyadic rationals. GMP accumulates their products and
 * sum exactly, with no n*epsilon allowance. Only the released double rounds;
 * compute that rounding error from the exact rational, upwards. */
SEXP dsvert_sum_products(SEXP columns) {
  if(TYPEOF(columns)!=VECSXP || XLENGTH(columns)<1)Rf_error("Expected product columns");
  R_xlen_t n=XLENGTH(VECTOR_ELT(columns,0)),p=XLENGTH(columns);
  for(R_xlen_t j=0;j<p;j++) {
    SEXP x=VECTOR_ELT(columns,j);
    if(TYPEOF(x)!=REALSXP || XLENGTH(x)!=n)Rf_error("Invalid product column");
    for(R_xlen_t i=0;i<n;i++)if(!R_FINITE(REAL(x)[i]))Rf_error("Nonfinite product column");
  }
  SEXP out=PROTECT(Rf_allocVector(REALSXP,2));
  mpq_t total,product,value;mpq_inits(total,product,value,NULL);
  for(R_xlen_t i=0;i<n;i++) {
    mpq_set_ui(product,1,1);
    for(R_xlen_t j=0;j<p;j++) {
      mpq_set_d(value,REAL(VECTOR_ELT(columns,j))[i]);mpq_mul(product,product,value);
    }
    mpq_add(total,total,product);
  }
  mpfr_t rounded;mpfr_init2(rounded,53);
  mpfr_set_q(rounded,total,MPFR_RNDN);REAL(out)[0]=mpfr_get_d(rounded,MPFR_RNDN);
  if(R_FINITE(REAL(out)[0])) {
    mpq_set_d(value,REAL(out)[0]);mpq_sub(value,total,value);mpq_abs(value,value);
    mpfr_set_q(rounded,value,MPFR_RNDU);REAL(out)[1]=mpfr_get_d(rounded,MPFR_RNDU);
  } else REAL(out)[1]=R_PosInf;
  mpfr_clear(rounded);mpq_clears(total,product,value,NULL);
  UNPROTECT(1);return out;
}

/* Directed MPFR intervals for Poisson's local likelihood constants. The
 * count and count+1 are exact inputs, including large integer doubles. Both
 * function evaluation and summation refine with the requested precision. */
SEXP dsvert_poisson_constants(SEXP counts, SEXP precision) {
  int bits=Rf_asInteger(precision);
  if(TYPEOF(counts)!=REALSXP || bits<64 || bits>1048576)Rf_error("Invalid count precision");
  for(R_xlen_t i=0;i<XLENGTH(counts);i++)
    if(!R_FINITE(REAL(counts)[i]) || REAL(counts)[i]<0 || floor(REAL(counts)[i])!=REAL(counts)[i])
      Rf_error("Expected finite nonnegative integer counts");
  mpfr_t y,arg,lo,hi,total_lo[2],total_hi[2],mid,delta;
  mpfr_init2(y,1100);mpfr_init2(arg,1100);
  mpfr_inits2(bits,lo,hi,mid,delta,(mpfr_ptr)0);
  for(int j=0;j<2;j++){mpfr_init2(total_lo[j],bits);mpfr_init2(total_hi[j],bits);mpfr_set_zero(total_lo[j],0);mpfr_set_zero(total_hi[j],0);}
  for(R_xlen_t i=0;i<XLENGTH(counts);i++) {
    mpfr_set_d(y,REAL(counts)[i],MPFR_RNDN);
    if(REAL(counts)[i]>0) {
      mpfr_log(lo,y,MPFR_RNDD);mpfr_log(hi,y,MPFR_RNDU);
      mpfr_mul(lo,lo,y,MPFR_RNDD);mpfr_mul(hi,hi,y,MPFR_RNDU);
      mpfr_add(total_lo[0],total_lo[0],lo,MPFR_RNDD);mpfr_add(total_hi[0],total_hi[0],hi,MPFR_RNDU);
    }
    mpfr_add_ui(arg,y,1,MPFR_RNDN);
    mpfr_lngamma(lo,arg,MPFR_RNDD);mpfr_lngamma(hi,arg,MPFR_RNDU);
    mpfr_add(total_lo[1],total_lo[1],lo,MPFR_RNDD);mpfr_add(total_hi[1],total_hi[1],hi,MPFR_RNDU);
  }
  SEXP result=PROTECT(Rf_allocVector(VECSXP,2));
  for(int j=0;j<2;j++) {
    SEXP out=PROTECT(Rf_allocVector(REALSXP,2));
    mpfr_add(mid,total_lo[j],total_hi[j],MPFR_RNDN);mpfr_div_2ui(mid,mid,1,MPFR_RNDN);
    REAL(out)[0]=mpfr_get_d(mid,MPFR_RNDN);
    if(R_FINITE(REAL(out)[0])) {
      mpfr_set_d(mid,REAL(out)[0],MPFR_RNDN);
      mpfr_sub(lo,mid,total_lo[j],MPFR_RNDU);mpfr_sub(hi,total_hi[j],mid,MPFR_RNDU);
      mpfr_max(delta,lo,hi,MPFR_RNDU);REAL(out)[1]=mpfr_get_d(delta,MPFR_RNDU);
    } else REAL(out)[1]=R_PosInf;
    SET_VECTOR_ELT(result,j,out);UNPROTECT(1);
    mpfr_clear(total_lo[j]);mpfr_clear(total_hi[j]);
  }
  mpfr_clears(y,arg,lo,hi,mid,delta,(mpfr_ptr)0);UNPROTECT(1);return result;
}

static const R_CallMethodDef methods[] = {
  {"dsvert_poisson_constants",(DL_FUNC)&dsvert_poisson_constants,2},
  {"dsvert_sum_products",(DL_FUNC)&dsvert_sum_products,1},
  {"dsvert_raw_slice",(DL_FUNC)&dsvert_raw_slice,3},
  {"dsvert_chebyshev",(DL_FUNC)&dsvert_chebyshev,4},
  {"dsvert_series_bound",(DL_FUNC)&dsvert_series_bound,3},
  {"dsvert_series_residual",(DL_FUNC)&dsvert_series_residual,4},
  {"dsvert_series_remainder",(DL_FUNC)&dsvert_series_remainder,4},
  {"dsvert_series_values",(DL_FUNC)&dsvert_series_values,2},
  {"dsvert_series_shifted_values",(DL_FUNC)&dsvert_series_shifted_values,4},
  {"dsvert_series_values_fast",(DL_FUNC)&dsvert_series_values_fast,2},
  {"dsvert_sum_values",(DL_FUNC)&dsvert_sum_values,1},
  {"dsvert_cloglog_slope",(DL_FUNC)&dsvert_cloglog_slope,4},
  {NULL,NULL,0}
};
void R_init_dsVert(DllInfo *dll) {R_registerRoutines(dll,NULL,methods,NULL,NULL);R_useDynamicSymbols(dll,FALSE);}
