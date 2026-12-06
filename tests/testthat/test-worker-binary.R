test_that("binary framing retains literal types and exact doubles", {
  values <- list(empty = list(), none = NULL, number = .1, flag = TRUE,
    text = "quoted\"\nUTF8-é", vector = c(-1.25, .1, 1/3),
    singleton = I(1.5), bytes = gsub("[\r\n]", "", jsonlite::base64_enc(as.raw(0:255))))
  observed <- .dsvert_binary_decode(.dsvert_binary_encode(values), FALSE)
  expect_identical(observed$number, values$number)
  expect_identical(observed$vector, as.list(values$vector))
  expect_identical(observed$singleton, list(1.5))
  expect_identical(observed$text, enc2utf8(values$text))
  expect_identical(observed$bytes, gsub("[\r\n]", "", values$bytes))
  expect_identical(observed$none, NULL)
  expect_identical(observed$empty, list())
  expect_identical(.dsvert_binary_decode(.dsvert_binary_encode(list(x=1:3)))$x, c(1,2,3))
  expect_identical(.dsvert_binary_decode(.dsvert_binary_encode(array(1, 1L)), FALSE), list(1))
  m <- matrix(as.double(1:6), 2L, 3L)
  expect_identical(.dsvert_binary_decode(.dsvert_binary_encode(m)), m)
})

test_that("binary decoding refuses truncation, versions and oversized counts", {
  frame <- .dsvert_binary_encode(list(x = c(.1,.2), s = "abc"))
  for (n in seq_len(length(frame)-1L))
    expect_error(.dsvert_binary_decode(frame[seq_len(n)]), "runtime|Runtime|frame")
  version <- frame; version[[5L]] <- as.raw(2L)
  expect_error(.dsvert_binary_decode(version), "version")
  expect_error(.dsvert_binary_decode(c(frame, as.raw(0))), "Trailing")
  for (tag in c(4L,5L,6L,7L,8L))
    expect_error(.dsvert_binary_decode(c(.dsvert_binary_magic, as.raw(c(tag,255,255,255,255)))), "count")
  expect_error(.dsvert_binary_encode(setNames(list(1,2), c("x","x"))), "unique")
})

test_that("binary command payload is smaller for numeric arrays", {
  values <- sin(seq_len(10000L))
  data <- list(values = values, frac_bits = 50L, ring = "ring127")
  frame <- .dsvert_binary_encode(data)
  expect_lt(length(frame), nchar(.dsvert_mpc_encode_json(data), type = "bytes"))
  expect_identical(unlist(.dsvert_binary_decode(frame, FALSE)$values), values)
})
