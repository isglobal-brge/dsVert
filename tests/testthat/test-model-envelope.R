test_that("relay envelopes preserve the existing model operation and payload", {
  storage<-new.env(parent=emptyenv());storage$.models<-new.env(parent=emptyenv())
  storage$.models[["envelope-test"]]<-new.env(parent=emptyenv())
  testthat::local_mocked_bindings(.session_storage=function()storage,
    .model_row_action=function(state,action,value,number,frame_name)
      list(action=action,value=value,number=number),
    .model_chain_action=function(state,action,value,number,frame_name)
      list(action=action,value=value,number=number),.package="dsVert")
  value<-paste(rep("Aa09_-",1000),collapse="")
  for(action in c("argument","row-put-raw","row-share-last","chain-put-raw","chain-confirm-last",
                 "chain-accept-keys-last","chain-receive-last","chain-share-last","chain-ack-last")) {
    header<-.model_encode(list(data="D",model="envelope-test",action=action,number=1L))
    packet<-paste0(sprintf("%08d",nchar(header)),header,value)
    expected<-vertModelDS("D","envelope-test",action,value,1L)
    expect_equal(vertModelDS(packet),expected)
    if(action=="argument")expect_identical(storage$.models[["envelope-test"]]$argument,value)
  }
})
