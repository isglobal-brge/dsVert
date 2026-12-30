.alignment_source <- function(state, env) {
  data <- tryCatch(get(state$data, envir=env),error=function(e)NULL)
  if (!is.data.frame(data) || !state$id %in% names(data))
    stop("The alignment table or identifier column is unavailable",call.=FALSE)
  ids <- data[[state$id]]
  if (!is.atomic(ids) || is.list(ids)) stop("Identifiers must be an atomic column",call.=FALSE)
  text <- enc2utf8(as.character(ids))
  if (is.double(ids) && !is.object(ids)) {
    # as.character rounds doubles to fewer digits than their stored precision.
    # Preserve distinct numeric identifiers and normalise signed zero.
    exact <- ids
    exact[!is.na(exact) & exact == 0] <- 0
    text <- sprintf("%.17g", exact)
  }
  eligible <- which(!is.na(ids))
  # Include missing positions and order in the private snapshot, with disjoint
  # encodings for missing and present values. Covariates are deliberately absent.
  text[is.na(ids)] <- ""
  encoded <- paste0("v",nchar(text,type="bytes"),":",text)
  encoded[is.na(ids)] <- "missing"
  list(data=data, ids=unname(as.list(encoded)), rows=as.list(eligible))
}

# Fixed conservative transport blocks; no dummy messages or size probes. With
# three or more owners the matching packets (already base64url) travel as one
# stream in the same blocks, cut by the lengths in the request and the reply.
vertAlignDS <- function(session, mode="run", value="", number=1L) {
  # A transfer block may arrive as one opaque literal (an 8-digit header length,
  # the header, the block), so that strict expression parsers do not rescan the
  # block for every routing argument. The named form remains available.
  if (missing(mode) && missing(value) && missing(number)) {
    packet<-session
    if (!is.character(packet) || length(packet)!=1L || is.na(packet) || !grepl("^[0-9]{8}",packet))
      stop("Invalid alignment transfer block",call.=FALSE)
    size<-as.integer(substr(packet,1L,8L))
    if (size<1L || size>1024L || nchar(packet,type="bytes")<8L+size)
      stop("Invalid alignment transfer block",call.=FALSE)
    header<-.vert_decode(substr(packet,9L,8L+size))
    if (!identical(names(header),c("session","number")) || !is.character(header$session) ||
        length(header$session)!=1L || !is.numeric(header$number) || length(header$number)!=1L)
      stop("Invalid alignment transfer block",call.=FALSE)
    session<-header$session;mode<-"put";number<-header$number
    value<-substr(packet,9L+size,nchar(packet,type="bytes"))
  }
  .validate_session_id(session)
  owner <- .session_storage()
  state <- owner$.align[[session]]
  if (!is.list(state)) stop("The alignment session was lost; send the saved object to ds.vert.align()",call.=FALSE)
  # DSLite passes calls in-process; its strict lexer takes expressions below
  # 1e6 characters. Remote connectors keep the conservative 128 KiB framing.
  name<-attr(parent.frame(),"name",exact=TRUE)
  dslite<-is.character(name)&&startsWith(name,"DSLiteEnv_")
  if (mode=="put") {
    limit<-if(dslite)786432L else 131072L
    if (!is.character(value) || length(value)!=1L || nchar(value,type="bytes")>limit ||
        number!=length(state$input)+1L) stop("Invalid alignment transfer block",call.=FALSE)
    state$input <- c(state$input,value);owner$.align[[session]]<-state
    return(list(received=number))
  }
  if (mode=="get") {
    block<-if(is.null(state$block))131072 else state$block
    if (!is.numeric(number) || length(number)!=1L || number<1 || number!=floor(number) ||
        number>ceiling(nchar(state$output,type="bytes")/block)) stop("Invalid alignment output block",call.=FALSE)
    return(list(value=substr(state$output,(number-1)*block+1,number*block)))
  }
  if (mode!="run") stop("Unknown alignment transfer step",call.=FALSE)
  stream<-paste0(state$input,collapse="")
  if (!nzchar(value)) {value<-stream;stream<-""}
  state$input<-NULL;state$output<-NULL;state$block<-NULL;owner$.align[[session]]<-state
  request<-.vert_decode(value)
  allowed<-c("Action","Message","Owner","Ticket","Step","Hop","Messages","Lengths","Budget")
  if (!is.list(request) || any(!names(request)%in%allowed) ||
      !request$Action%in%c("prepare","mask","forward","finish","collect","select","receipt","ack","ticket","multi","relay"))
    stop("Unknown alignment operation",call.=FALSE)
  relay<-request$Action%in%c("multi","relay")
  if (relay) {
    lengths<-unlist(request$Lengths)
    if (is.null(lengths)) lengths<-integer()
    if (!is.numeric(lengths) || any(lengths<1) || any(lengths!=floor(lengths)) ||
        sum(lengths)!=nchar(stream,type="bytes") || !grepl("^[A-Za-z0-9_-]*$",stream))
      stop("Invalid alignment transfer block",call.=FALSE)
    ends<-cumsum(lengths)
    request$Packets<-if(length(lengths)) as.list(substring(stream,ends-lengths+1,ends)) else list()
    request$Lengths<-NULL
  } else if (nzchar(stream)) stop("Invalid alignment transfer block",call.=FALSE)
  request$Session<-session
  if (request$Action=="prepare") {
    source<-.alignment_source(state,parent.frame())
    .dsvert_guard_subset(length(source$rows))
    # Conservative admission budget for the current in-memory matching kernel.
    # It is a byte budget, independent of identifier range or a row bucket.
    estimate<-as.numeric(utils::object.size(source$ids))+512*length(source$ids)
    if (estimate>512*1024^2) stop("This alignment needs more than the worker's 512 MiB matching budget; a streaming core is required",call.=FALSE)
    request$IDs<-source$ids;request$Rows<-source$rows
    request$Minimum<-.dsvert_disclosure_settings()$nfilter.subset
  }
  result<-.callMpcTool("alignment",request)
  if (relay) {
    packets<-as.character(unlist(result$packets))
    header<-list(to=as.list(as.character(unlist(result$to))),lengths=as.list(nchar(packets,type="bytes")),
      status=result$status)
    state$output<-paste0(packets,collapse="");state$block<-if(dslite)8388608 else 131072
    owner$.align[[session]]<-state
    encoded<-base64_to_base64url(gsub("[\r\n]","",jsonlite::base64_enc(charToRaw(
      as.character(jsonlite::toJSON(header,auto_unbox=TRUE,null="null"))))))
    return(list(value=encoded,blocks=ceiling(nchar(state$output,type="bytes")/state$block)))
  }
  encoded<-base64_to_base64url(gsub("[\r\n]","",jsonlite::base64_enc(charToRaw(
    as.character(jsonlite::toJSON(result,auto_unbox=TRUE,null="null"))))))
  if(nchar(encoded,type="bytes")<=131072L) return(list(value=encoded))
  state$output<-encoded;owner$.align[[session]]<-state
  list(blocks=ceiling(nchar(encoded,type="bytes")/131072))
}

vertAlignedDS <- function(session) {
  owner<-.session_storage();state<-owner$.align[[session]]
  if (!is.list(state)) stop("The alignment session was lost; send the saved object again",call.=FALSE)
  source<-.alignment_source(state,parent.frame())
  result<-.callMpcTool("alignment",list(Action="rows",Session=session,IDs=source$ids))
  rows<-as.integer(unlist(result$rows));.dsvert_guard_subset(length(rows))
  data<-source$data[rows,,drop=FALSE];rownames(data)<-NULL
  attr(data,"dsvert.alignment")<-list(id=result$alignment,n=length(rows))
  if (is.null(owner$.aligned_views)) owner$.aligned_views<-new.env(parent=emptyenv())
  owner$.aligned_views[[state$data]]<-list(data=data,id=state$id,
    rows=rows,fingerprint=digest::digest(source$ids,algo="sha256"))
  data
}

.aligned_data <- function(name, env) {
  owner<-.session_storage()
  view<-if(is.environment(owner$.aligned_views))owner$.aligned_views[[name]] else NULL
  if(is.null(view))return(get(name,envir=env))
  source<-.alignment_source(list(data=name,id=view$id),env)
  if(!identical(digest::digest(source$ids,algo="sha256"),view$fingerprint))
    stop("The identifier column changed; call ds.vert.align() again",call.=FALSE)
  out<-source$data[view$rows,,drop=FALSE]
  attr(out,"dsvert.alignment")<-attr(view$data,"dsvert.alignment")
  out
}

vertStatusDS <- function(data) {
  value<-.aligned_data(data,parent.frame())
  info<-attr(value,"dsvert.alignment",exact=TRUE)
  if(is.null(info))return(list(aligned=FALSE,n=NA_integer_,alignment=""))
  .dsvert_guard_subset(nrow(value))
  list(aligned=TRUE,n=nrow(value),alignment=info$id)
}
