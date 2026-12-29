test_that("private numeric frames preserve binary64 values and singleton shape", {
  for(values in list(numeric(),1,c(0,-0,2^-1074,-2^-1074,1.2345678901234567,1e300))) {
    encoded<-.mpc_binary_values(values)
    raw<-jsonlite::base64_dec(encoded)
    expect_identical(raw,writeBin(as.double(values),raw(),size=8L,endian="little"))
    expect_identical(readBin(raw,"double",n=length(values),size=8L,endian="little"),as.double(values))
  }
})
