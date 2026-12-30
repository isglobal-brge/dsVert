# Synthetic native C1-C5 family kernels against independent plain R.
# Build internal/cross with -tags dsvert_p5_test.
# Usage: Rscript tests/p5/test-chain-shares.R TEST_BINARY SCRATCH_DIRECTORY
args <- commandArgs(TRUE)
binary <- normalizePath(args[1]); root <- normalizePath(args[2],mustWork=FALSE)
dir.create(root,recursive=TRUE,showWarnings=FALSE,mode="0700")
library(jsonlite); library(survival)
text <- function(x) format(round(x),scientific=FALSE,trim=TRUE,digits=22)
bound <- paste0("1",paste(rep("0",32),collapse=""))
vector <- function(name,terms) list(Name=name,Terms=lapply(terms,function(term)lapply(term,text)))
pair <- function(name,left,right) list(Name=name,Left=left,Right=right,Bound=bound)
run_kernel <- function(owners,vectors,products,name) {
  input <- file.path(root,paste0(name,"-",owners,"-input.json"))
  output <- file.path(root,paste0(name,"-",owners,"-output.json"))
  write_json(list(Owners=owners,Bound=bound,Vectors=vectors,Products=products),input,auto_unbox=TRUE)
  status <- system2(binary,c("-test.run=^TestChainFamiliesFile$","-test.timeout=14m"),
    env=c(paste0("DSVERT_P5_CHAIN_INPUT=",input),paste0("DSVERT_P5_CHAIN_OUTPUT=",output),"GOMAXPROCS=1"),
    stdout=file.path(root,paste0(name,"-",owners,".log")),stderr=file.path(root,paste0(name,"-",owners,".err")),timeout=870)
  stopifnot(status==0); fromJSON(output,simplifyVector=FALSE)
}
set.seed(5305); n <- 24L; cluster <- rep(1:6,each=4)
X <- cbind(x=rep(-2:3,4),z=sample(-3:3,n,TRUE)); y <- 2*X[,1]-X[,2]+sample(-3:3,n,TRUE)
beta <- as.numeric(coef(lm(y~X-1))); scale <- 2^40; bq <- round(beta*scale)
U <- rowsum(X*as.numeric(y-X%*%beta),cluster); meat <- crossprod(U)
records <- list()
for(owners in 2:3) {
  vectors <- list()
  for(k in 1:2) {
    terms <- list()
    for(member in 1:4) {
      rows <- seq(member,n,by=4)
      for(j in 0:2) {
        f <- replicate(owners,rep(1,6),simplify=FALSE)
        f[[k]] <- f[[k]]*X[rows,k]
        if(j==0L) f[[owners]] <- f[[owners]]*y[rows]*scale else {
          f[[j]] <- f[[j]]*X[rows,j]
          f[[owners]] <- f[[owners]]*(-bq[j])
        }
        terms[[length(terms)+1L]] <- f
      }
    }
    vectors[[k]] <- vector(paste0("U",k),terms)
  }
  result <- run_kernel(owners,vectors,list(pair("m11","U1","U1"),pair("m12","U1","U2"),pair("m22","U2","U2")),"gee")
  actual <- c(as.numeric(result$totals$m11),as.numeric(result$totals$m12),as.numeric(result$totals$m22))/scale^2
  error <- max(abs(actual-c(meat[1,1],meat[1,2],meat[2,2])))
  bread <- solve(crossprod(X))
  actual_meat <- matrix(c(actual[1],actual[2],actual[2],actual[3]),2)
  covariance_error <- max(abs(bread%*%actual_meat%*%bread-bread%*%meat%*%bread))
  stopifnot(error<1e-8,covariance_error<1e-8,!result$production_release)
  result$covariance_maximum_absolute_error <- covariance_error
  result$maximum_absolute_error <- error; records[[paste0("gee",owners)]] <- result
}
bound <- paste0("1",paste(rep("0",45),collapse=""))
# Cox risk masks and deaths are held by the last owner. Local exponentials
# are quantized independently. A and final means are reference inputs here;
# this kernel comparison is not an end-to-end engine fit.
n <- 12L; X <- cbind(x=rep(-1:2,3),z=rep(c(2,-1,0),4)); time <- rep(1:6,each=2); status <- rep(c(1,0,1),4); beta <- c(.07,-.04)
events <- sort(unique(time[status==1])); risk <- outer(time,events,">="); deaths <- vapply(events,function(e)sum(status[time==e]),0)
weight <- exp(as.numeric(X%*%beta)); R <- colSums(risk*weight)
G <- crossprod(risk,weight*X); mean <- G/R
reference <- coxph(Surv(time,status)~X,init=beta,ties="breslow",control=coxph.control(iter.max=0),x=TRUE,y=TRUE)
score <- colSums(residuals(reference,type="score")); info <- solve(reference$var)
for(owners in 2:3) {
  local_exp <- lapply(1:owners,function(i) if(i<=2)round(exp(X[,i]*beta[i])*2^32) else rep(2^32,n))
  moment <- function(name,columns) {
    terms <- lapply(seq_len(n),function(row){
      factors <- lapply(local_exp,function(v)rep(v[row],length(events)))
      for(j in columns)factors[[j]] <- factors[[j]]*X[row,j]
      factors[[owners]] <- factors[[owners]]*risk[row,]*deaths
      factors
    }); vector(name,terms)
  }
  constant <- function(name,v) {f<-replicate(owners,rep(1,length(events)),simplify=FALSE);f[[1]]<-round(v*scale);vector(name,list(f))}
  vectors <- list(moment("G1",1),moment("G2",2),moment("H11",c(1,1)),moment("H12",c(1,2)),moment("H22",c(2,2)),constant("A",1/R),constant("M1",mean[,1]),constant("M2",mean[,2]),constant("DM1",deaths*mean[,1]),constant("DM2",deaths*mean[,2]))
  products <- list(pair("g1","G1","A"),pair("g2","G2","A"),pair("h11","H11","A"),pair("h12","H12","A"),pair("h22","H22","A"),pair("o11","DM1","M1"),pair("o12","DM1","M2"),pair("o22","DM2","M2"))
  result <- run_kernel(owners,vectors,products,"cox")
  v <- vapply(result$totals,as.numeric,0)
  actual_score <- colSums(X*status)-v[c("g1","g2")]/(2^(32*owners)*scale)
  actual_info <- v[c("h11","h12","h22")]/(2^(32*owners)*scale)-v[c("o11","o12","o22")]/scale^2
  error <- max(abs(c(actual_score-score,actual_info-c(info[1,1],info[1,2],info[2,2]))))
  stopifnot(error<1e-8,!result$production_release)
  result$maximum_absolute_error <- error;result$note <- "moment kernels; A and final means are synthetic references"
  records[[paste0("cox",owners)]] <- result
}
write_json(records,file.path(root,"family-results.json"),pretty=TRUE,auto_unbox=TRUE)
cat("C1-C5 GEE sandwich and Cox moments agree with plain R for two and three owners.\n")
