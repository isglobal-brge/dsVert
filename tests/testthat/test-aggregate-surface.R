test_that("every registered remote method has the namespace refusal guard", {
  registered <- .dsvert_registered_remote_methods(system.file("DESCRIPTION",package="dsVert"))
  expect_gt(length(registered), 0L)
  for (name in registered) {
    value <- get(name, asNamespace("dsVert"))
    expect_true(is.function(value), info = name)
    expect_identical(attr(value, "dsvert.guarded.entrypoint"), name)
  }
})

test_that("legacy PSI row-index releases are absent remotely", {
  legacy <- c(
    "psiInitDS", "psiStoreBlobDS",
    "psiStoreTransportKeysDS", "psiMaskIdsDS", "psiExportMaskedDS",
    "psiProcessTargetDS", "psiDoubleMaskDS", "psiExportMatchedIndicesDS",
    "psiComputeCommonIndicesDS", "psiExportCommonIndicesDS",
    "psiAlignmentManifestDS", "psiMatchAndAlignDS", "psiSelfAlignDS",
    "psiFilterCommonDS", "psiGetMatchedIndicesDS",
    "psiPaddedExactTransportDS")
  description <- read.dcf(.dsvert_test_package_file("DESCRIPTION"))
  registered <- c(
    trimws(strsplit(description[1L, "AggregateMethods"], ",",
                    fixed = TRUE)[[1L]]),
    trimws(strsplit(description[1L, "AssignMethods"], ",",
                    fixed = TRUE)[[1L]]))
  expect_false(any(legacy %in% registered))
  expect_false(any(legacy %in% getNamespaceExports("dsVert")))
  expect_false(any(vapply(
    legacy, exists, logical(1L), envir = asNamespace("dsVert"),
    inherits = FALSE)))
})
