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
