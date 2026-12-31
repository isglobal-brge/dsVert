test_that("public literal decoder preserves types and refuses symbols", {
  encode <- function(type, values, names = NULL) .dsvert_dsi_text_encode(
    as.character(jsonlite::toJSON(list(type = type, values = values, names = names),
      auto_unbox = TRUE, null = "null", na = "null", digits = NA)))
  invoke <- function(text) eval(call("dsvertLiteralDS", payload = text))
  expect_identical(invoke(encode("integer", list(1L, 2L))), c(1L, 2L))
  expect_identical(invoke(encode("double", list())), numeric())
  expect_identical(invoke(encode("character", list("a", "b"), list("x", "y"))), c(x = "a", y = "b"))
  private <- encode("double", list(1, 2))
  expect_error(dsvertLiteralDS(private), "quoted string")
  expect_error(dsvertLiteralDS(paste0(private, "")), "quoted string")
  expect_error(invoke(encode("function", list("system"))), "Invalid literal")
  expect_error(invoke(encode("integer", list(1.5))), "Invalid literal element")
})

test_that("assignment literals preserve the quoted-only boundary", {
  payload <- jsonlite::toJSON(list(type="character",values=list("x","y"),names=NULL),auto_unbox=TRUE,null="null")
  expect_equal(do.call(dsvertLiteralAssignDS,list(payload=.dsvert_dsi_text_encode(as.character(payload)))),c("x","y"))
  secret <- "server data"
  expect_error(dsvertLiteralAssignDS(secret),"quoted string")
})

test_that("double literals keep infinite and NaN values apart from NA", {
  # The client encodes what JSON cannot hold as these strings, and doubles
  # with seventeen significant digits.
  encode <- function(type, values) .dsvert_dsi_text_encode(as.character(
    jsonlite::toJSON(list(type = type, values = values, names = NULL),
      auto_unbox = TRUE, null = "null", na = "null", digits = I(17))))
  invoke <- function(text) eval(call("dsvertLiteralDS", payload = text))
  edges <- invoke(encode("double", list("-Inf", 27, 1/3, "Inf", NULL, "NaN")))
  expect_identical(edges, c(-Inf, 27, 1/3, Inf, NA, NaN))
  expect_true(is.na(edges[[5L]]) && !is.nan(edges[[5L]]))
  expect_identical(invoke(encode("character", list("Inf", "NaN"))), c("Inf", "NaN"))
  expect_error(invoke(encode("integer", list("Inf"))), "Invalid literal element")
  expect_error(invoke(encode("double", list("inf"))), "Invalid literal element")
  expect_error(invoke(encode("double", list("1"))), "Invalid literal element")
})
