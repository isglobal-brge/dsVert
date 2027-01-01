# Synthetic fixture orchestration. The same generated frame supplies admission,
# owner QR preparation, the share fit and the final H8 check. No production API.
# H8 coverage is explicitly the declared band/rho fixed-design coverage; this
# harness does not implement or claim per-person weighted leverage.
p5_scale_gate <- function(binary,request,root,stage,rho=NULL) {
 if(!is.null(request$Eligibility))stop("whole guard preparation requires the declared public complete frame")
 if(is.null(rho))rho<-if(identical(request$Family,"multinomial") && request$Classes>5L)8 else 4
 source("tests/p5/protected-guard.R")
 parts<-lapply(seq_len(request$Owners),function(o)request$X[,request$ColumnOwners==o-1L,drop=FALSE])
 # The design already contains exactly the requested intercept, if any.
 q<-p5_protected_request(parts,stage,rhos=rho,k=3L,intercept=FALSE)
 input<-file.path(root,paste0(stage,"-input.json"));output<-file.path(root,paste0(stage,"-output.json"))
 write_json(list(q),input,auto_unbox=TRUE,digits=16)
 rc<-system2(binary,c("-test.run=^TestGuardProtectedFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_GUARD_INPUT=",input),paste0("DSVERT_GUARD_OUTPUT=",output),"GOMEMLIMIT=1250MiB"),stdout=file.path(root,paste0(stage,".log")),stderr=file.path(root,paste0(stage,".err")),timeout=875)
 stopifnot(rc==0);a<-fromJSON(output,simplifyVector=FALSE)[[1]]
 list(pass=isTRUE(unlist(a$pass)[1]),measurement=a,scope="H8 declared band/rho fixed-design guard",rho=rho,band=.5,per_person_weighted_leverage=FALSE)
}
p5_scale_admit <- function(binary,input,root) {
 output<-file.path(root,"admission-output.json")
 rc<-system2(binary,c("-test.run=^TestScaleAdmissionFile$","-test.v","-test.timeout=870s"),env=c(paste0("DSVERT_SCALE_ADMISSION_INPUT=",input),paste0("DSVERT_SCALE_ADMISSION_OUTPUT=",output),"GOMEMLIMIT=1250MiB"),stdout=file.path(root,"admission.log"),stderr=file.path(root,"admission.err"),timeout=875)
 stopifnot(rc==0);a<-fromJSON(output,simplifyVector=FALSE);stopifnot(a$counts_opened==0L,a$output_bits==1L);a
}
