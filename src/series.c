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
    if(kind==2) {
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
  if(na<1||nb<1||precision<64||kind<0||kind>2||!R_FINITE(REAL(radii)[0])||!R_FINITE(REAL(radii)[1]))error("Invalid series arguments");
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
  mpfr_set_ui(magnitude,1,MPFR_RNDN);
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
static int series_extended(const double *co,R_xlen_t degree,double input,double *result) {
#if LDBL_MANT_DIG > DBL_MANT_DIG && FLT_RADIX == 2
  long double x=input,a=0,b=0,bound=0,eps=LDBL_EPSILON;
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
  if(isfinite(out)&&isfinite(error)&&error<=DBL_EPSILON*fabsl((long double)out)) {
    *result=out;return 1;
  }
#endif
  return 0;
}

/* Local catalogue factors: the ordinary entry evaluates at 128 bits. The
   fast entry first tries an enclosed extended-precision evaluation, and
   falls back to the same MPFR calculation when it cannot certify it. */
static SEXP series_values(SEXP input,SEXP coefficients,int fast) {
  if(TYPEOF(input)!=REALSXP||TYPEOF(coefficients)!=REALSXP||XLENGTH(coefficients)<1)
    error("Invalid local series arguments");
  R_xlen_t n=XLENGTH(input),degree=XLENGTH(coefficients)-1;
  for(R_xlen_t k=0;k<=degree;k++)if(!R_FINITE(REAL(coefficients)[k]))error("Invalid local series coefficients");
  for(R_xlen_t i=0;i<n;i++)if(!R_FINITE(REAL(input)[i])||fabs(REAL(input)[i])>1)error("Local series input is outside its interval");
  SEXP result=PROTECT(allocVector(REALSXP,n));
  mpfr_t x,a,b,c,value;
  mpfr_inits2(128,x,a,b,c,value,(mpfr_ptr)0);
  mpfr_t *coefficient=values(degree+1,128);
  for(R_xlen_t k=0;k<=degree;k++)mpfr_set_d(coefficient[k],REAL(coefficients)[k],MPFR_RNDN);
  for(R_xlen_t i=0;i<n;i++) {
    if(fast&&series_extended(REAL(coefficients),degree,REAL(input)[i],&REAL(result)[i]))continue;
    mpfr_set_d(x,REAL(input)[i],MPFR_RNDN);mpfr_mul_2ui(x,x,1,MPFR_RNDN);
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
SEXP dsvert_series_values(SEXP input,SEXP coefficients) {return series_values(input,coefficients,0);}
SEXP dsvert_series_values_fast(SEXP input,SEXP coefficients) {return series_values(input,coefficients,1);}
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
static const R_CallMethodDef methods[] = {
  {"dsvert_raw_slice",(DL_FUNC)&dsvert_raw_slice,3},
  {"dsvert_chebyshev",(DL_FUNC)&dsvert_chebyshev,4},
  {"dsvert_series_bound",(DL_FUNC)&dsvert_series_bound,3},
  {"dsvert_series_residual",(DL_FUNC)&dsvert_series_residual,4},
  {"dsvert_series_remainder",(DL_FUNC)&dsvert_series_remainder,4},
  {"dsvert_series_values",(DL_FUNC)&dsvert_series_values,2},
  {"dsvert_series_values_fast",(DL_FUNC)&dsvert_series_values_fast,2},
  {"dsvert_sum_values",(DL_FUNC)&dsvert_sum_values,1},
  {NULL,NULL,0}
};
void R_init_dsVert(DllInfo *dll) {R_registerRoutines(dll,NULL,methods,NULL,NULL);R_useDynamicSymbols(dll,FALSE);}
