#include <R.h>
#include <Rinternals.h>
#include <math.h>
#include <string.h>

/* Copy a bounded frame slice without allocating one R index per byte. */
SEXP dsvert_raw_slice(SEXP bytes, SEXP first, SEXP count) {
  if(TYPEOF(bytes)!=RAWSXP || TYPEOF(first)!=REALSXP || XLENGTH(first)!=1 ||
     TYPEOF(count)!=REALSXP || XLENGTH(count)!=1)
    error("Invalid runtime frame slice");
  double at=REAL(first)[0], n=REAL(count)[0], size=(double)XLENGTH(bytes);
  if(!R_FINITE(at) || !R_FINITE(n) || at<1 || n<0 || floor(at)!=at ||
     floor(n)!=n || at-1>size || n>size-(at-1))
    error("Invalid runtime frame slice");
  SEXP result=PROTECT(allocVector(RAWSXP,(R_xlen_t)n));
  if(n)memcpy(RAW(result),RAW(bytes)+(R_xlen_t)(at-1),(size_t)n);
  UNPROTECT(1);return result;
}
