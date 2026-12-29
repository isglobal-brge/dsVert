test_that("local design bands bound rows independently of table size", {
  make_parent<-function(x,site="A") {
    p<-new.env(parent=emptyenv());p$done<-1:2;p$site<-site;p$n<-nrow(x)
    p$roles<-list();p$expressions<-list(x=list(one=x[,1,drop=FALSE]),
      z=list(one=x[,2,drop=FALSE]))
    column<-function(id,owner)list(name=id,site=owner,
      factors=list(list(id=id,site=owner,code=1L,column=1L)))
    p$plan<-list(formula="y~x+z",keys=list(A="a",B="b"),
      columns=list(column("y","A"),column("x","A"),column("z","B")))
    p
  }
  for(value in c(0,1,1+2^-52,2,2+2^-51,2^-100)) {
    x<-cbind(c(value,-value,0),c(value/2,0,-value/2))
    a<-make_parent(x);b<-make_parent(x,"B")
    .model_predictor(a,c(0,0,0));.model_predictor(b,c(0,0,0))
    expect_gte(a$design_radius,max(sqrt(1+x[,1]^2)))
    expect_gte(b$design_radius,max(abs(x[,2])))
    combined<-max(a$design_radius,b$design_radius)*2
    expect_gte(combined,max(sqrt(1+rowSums(x*x))))
    repeated<-make_parent(x[rep(1:3,1000),])
    .model_predictor(repeated,c(0,0,0))
    expect_identical(repeated$design_radius,a$design_radius)
    .model_predictor(a,c(.1,.2,.3))
    expect_identical(a$design_radius,repeated$design_radius)
  }
})
