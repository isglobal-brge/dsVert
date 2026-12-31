# Versioned local R/Go value framing. The outer worker frame enforces 256 MiB;
# every nested count is checked against remaining bytes before allocation.
.dsvert_binary_magic <- as.raw(c(68L, 83L, 86L, 66L, 1L))

.dsvert_binary_encode <- function(value) {
  con <- rawConnection(raw(), "wb")
  on.exit(close(con))
  put_count <- function(n) {
    if (!is.finite(n) || n < 0 || n > 256 * 1024^2)
      stop("Runtime binary length limit", call. = FALSE)
    writeBin(as.integer(n), con, size = 4L, endian = "big")
  }
  put <- function(x, depth = 0L) {
    if (depth > 64L) stop("Runtime binary nesting limit", call. = FALSE)
    tag <- function(n) writeBin(as.raw(n), con)
    if (is.null(x)) { tag(0L); return(invisible(NULL)) }
    if (is.raw(x)) { tag(5L); put_count(length(x)); writeBin(x, con); return(invisible(NULL)) }
    shape <- dim(x)
    if (length(shape) > 1L) {
      tag(6L); put_count(shape[[1L]])
      for (i in seq_len(shape[[1L]])) {
        part <- do.call(`[`, c(list(x, i), rep(list(TRUE), length(shape)-1L), list(drop = FALSE)))
        dim(part) <- shape[-1L]
        put(part, depth + 1L)
      }
      return(invisible(NULL))
    }
    if (is.list(x) && !is.null(names(x))) {
      if (anyNA(names(x)) || any(!nzchar(names(x))) || anyDuplicated(names(x)))
        stop("Runtime binary object keys must be unique", call. = FALSE)
      tag(7L); put_count(length(x))
      for (i in seq_along(x)) { put(names(x)[[i]], depth + 1L); put(x[[i]], depth + 1L) }
      return(invisible(NULL))
    }
    if (is.list(x) || length(x) != 1L || inherits(x, "AsIs") || length(shape)) {
      strings <- is.character(x) && !anyNA(x)
      if (is.list(x) && length(x) && all(vapply(x, function(y)
          is.character(y) && length(y) == 1L && !is.na(y), logical(1L)))) {
        x <- unlist(x, use.names = FALSE)
        strings <- TRUE
      }
      # readBin's native character reader accepts at most 10,000 bytes per
      # terminated element. Longer strings retain the general value encoding.
      if (strings) strings <- all(nchar(enc2utf8(x), type = "bytes") < 10000L)
      if (strings) {
        x <- enc2utf8(as.character(x))
        if (!all(validUTF8(x))) stop("Invalid runtime UTF8", call. = FALSE)
        tag(9L); put_count(length(x)); put_count(sum(nchar(x, type = "bytes")) + length(x))
        writeBin(x, con, useBytes = TRUE)
      } else if (is.numeric(x) && !anyNA(x) && all(is.finite(x))) {
        tag(8L); put_count(length(x)); writeBin(as.double(x), con, size = 8L, endian = "little")
      } else {
        tag(6L); put_count(length(x))
        for (i in seq_along(x)) put(unclass(x[[i]]), depth + 1L)
      }
      return(invisible(NULL))
    }
    if (is.na(x) || (is.numeric(x) && !is.finite(x))) { tag(0L); return(invisible(NULL)) }
    if (is.logical(x)) { tag(if (x) 2L else 1L); return(invisible(NULL)) }
    if (is.numeric(x)) { tag(3L); writeBin(as.double(x), con, size = 8L, endian = "little"); return(invisible(NULL)) }
    if (!is.character(x)) stop("Unsupported runtime binary type", call. = FALSE)
    x <- enc2utf8(x)
    if (!isTRUE(validUTF8(x))) stop("Invalid runtime UTF8", call. = FALSE)
    bytes <- charToRaw(x)
    if (length(bytes) >= 64L && grepl("^[A-Za-z0-9+/]+={0,2}$", x, perl = TRUE)) {
      decoded <- tryCatch(jsonlite::base64_dec(x), error = function(e) NULL)
      if (!is.null(decoded) && identical(gsub("[\r\n]", "", jsonlite::base64_enc(decoded)), x)) {
        tag(5L); put_count(length(decoded)); writeBin(decoded, con); return(invisible(NULL))
      }
    }
    tag(4L); put_count(length(bytes)); writeBin(bytes, con)
  }
  writeBin(.dsvert_binary_magic, con)
  put(value)
  result <- rawConnectionValue(con)
  if (length(result) > 256 * 1024^2) stop("Runtime binary frame limit", call. = FALSE)
  result
}

.dsvert_binary_simplify <- function(x) {
  if (!is.list(x) || !length(x)) return(x)
  x <- lapply(x, .dsvert_binary_simplify)
  if (!is.null(names(x))) return(x)
  atomic <- vapply(x, function(y) is.null(y) || (is.atomic(y) && length(y) == 1L), logical(1L))
  if (all(atomic)) {
    kinds <- vapply(x, typeof, character(1L))
    if (all(kinds %in% c("NULL", "logical", "integer", "double")) ||
        all(kinds %in% c("NULL", "character"))) {
      return(unlist(lapply(x, function(y) if (is.null(y)) NA else y), use.names = FALSE))
    }
  }
  if (all(vapply(x, function(y) is.atomic(y) && is.null(names(y)), logical(1L))) &&
      length(unique(lengths(x))) == 1L && length(unique(vapply(x, typeof, character(1L)))) == 1L)
    return(do.call(rbind, x))
  x
}

.dsvert_binary_decode <- function(bytes, simplify = TRUE) {
  if (!is.raw(bytes) || length(bytes) < 6L || !identical(bytes[1:5], .dsvert_binary_magic))
    stop("Unsupported runtime frame version", call. = FALSE)
  at <- 6L
  take <- function(n) {
    if (!is.finite(n) || n < 0 || n > length(bytes) - at + 1L)
      stop("Truncated runtime binary frame", call. = FALSE)
    if (!n) return(raw())
    value <- if(n>=4096L) .Call("dsvert_raw_slice",bytes,as.double(at),as.double(n),PACKAGE="dsVert") else bytes[seq.int(at, length.out = n)]
    at <<- at + n
    value
  }
  count <- function(width = 1L) {
    n <- readBin(take(4L), integer(), size = 4L, endian = "big")
    if (n < 0L || n > (length(bytes) - at + 1L)/width)
      stop("Invalid runtime binary count", call. = FALSE)
    n
  }
  get <- function(depth = 0L) {
    if (depth > 64L) stop("Runtime binary nesting limit", call. = FALSE)
    tag <- as.integer(take(1L))
    if (tag == 0L) return(NULL)
    if (tag %in% 1:2) return(tag == 2L)
    if (tag == 3L) {
      value <- readBin(take(8L), double(), size = 8L, endian = "little")
      if (!is.finite(value)) stop("Nonfinite runtime binary value", call. = FALSE)
      if (value > -.Machine$integer.max && value <= .Machine$integer.max && value == floor(value))
        value <- as.integer(value)
      return(value)
    }
    if (tag %in% 4:5) {
      value <- take(count())
      if (tag == 5L) return(gsub("[\r\n]", "", jsonlite::base64_enc(value)))
      value <- rawToChar(value)
      if (!isTRUE(validUTF8(value))) stop("Invalid runtime UTF8", call. = FALSE)
      Encoding(value) <- "UTF-8"
      return(value)
    }
    if (tag %in% c(6L, 8L)) {
      n <- count(if (tag == 8L) 8L else 1L)
      if (tag == 8L) {
        values <- readBin(take(n*8), double(), n = n, size = 8L, endian = "little")
        if (any(!is.finite(values))) stop("Nonfinite runtime binary vector", call. = FALSE)
        return(if (isTRUE(simplify) && n) values else as.list(values))
      }
      values <- vector("list", n)
      for (i in seq_len(n)) values[i] <- list(get(depth + 1L))
      return(values)
    }
    if (tag == 9L) {
      n <- count(); value <- take(count())
      ends <- which(value == as.raw(0))
      if (length(value) < n || length(ends) != n ||
          (n && tail(value, 1L) != as.raw(0)) || (!n && length(value)))
        stop("Invalid runtime string vector", call. = FALSE)
      if (any(diff(c(0L, ends)) > 10000L))
        stop("Runtime string vector element limit", call. = FALSE)
      values <- if (n) readBin(value, character(), n = n) else character()
      if (length(values) != n || !all(validUTF8(values)))
        stop("Invalid runtime UTF8 vector", call. = FALSE)
      Encoding(values) <- "UTF-8"
      return(if (isTRUE(simplify) && n) values else as.list(values))
    }
    if (tag == 7L) {
      n <- count(6L); values <- vector("list", n); keys <- character(n)
      for (i in seq_len(n)) {
        key <- get(depth + 1L)
        if (!is.character(key) || length(key) != 1L || !nzchar(key))
          stop("Invalid runtime binary key", call. = FALSE)
        keys[[i]] <- key; values[i] <- list(get(depth + 1L))
      }
      if (anyDuplicated(keys)) stop("Duplicate runtime binary key", call. = FALSE)
      names(values) <- keys
      return(values)
    }
    stop("Unknown runtime binary value tag", call. = FALSE)
  }
  value <- get()
  if (at != length(bytes) + 1L) stop("Trailing runtime binary data", call. = FALSE)
  if (isTRUE(simplify)) .dsvert_binary_simplify(value) else value
}
