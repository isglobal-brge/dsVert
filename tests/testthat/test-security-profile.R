


test_that("server and provisioner attestation canonicalization has a golden vector", {
  description <- tempfile("dsvert-surface-description-")
  withr::defer(unlink(description))
  writeLines(c(
    "Package: dsVert",
    "Version: 1.0.0",
    "AggregateMethods: safeAggregateDS",
    "AssignMethods: safeAssignDS"), description)
  expect_identical(
    .dsvert_remote_surface_attestation_expected(description),
    paste0(
      "dsvert-custodian-surface-attestation-v1:",
      "dsvert-disclosure-safe-v1:",
      "dcca8dcf15580d69dc64893918cf8e78063438497c83d7c8203cd8284a1117b7"))

  writeLines(c(
    "Package: dsVert", "Version: 1.0.0",
    "AggregateMethods: c=base::c"), description)
  expect_error(
    .dsvert_remote_surface_attestation_expected(description),
    "aliases are forbidden")
  expect_error(
    .dsvert_remote_surface_attestation_expected(
      description, profile_name = "default"),
    "unused argument")
})



test_that("only the purpose-bound padded PSI surface is admitted", {
  .dsvert_test_set_remote_gate("disclosure_safe")
  on.exit(.dsvert_test_set_remote_gate("compatibility_tests"), add = TRUE)
  protected <- data.frame(x = seq_len(10L))
  padded <- c(
    "psiPaddedInitDS", "psiPaddedBindDS", "psiPaddedConfirmDS",
    "psiPaddedPrepareDS", "psiPaddedReferenceExportDS",
    "psiPaddedTargetProcessDS", "psiPaddedReferenceDoubleDS",
    "psiPaddedTargetMatchDS", "psiPaddedMembershipAcceptDS",
    "psiPaddedANDStartDS", "psiPaddedANDFinalizeDS",
    "psiPaddedANDAcceptDS", "psiPaddedFinalPrepareDS",
    "psiPaddedAttestationDS", "psiPaddedRelayExchangeDS",
    "psiPaddedFilterDS")
  legacy <- c(
    "psiInitDS", "psiStoreBlobDS", "psiStoreTransportKeysDS",
    "psiMaskIdsDS", "psiExportMaskedDS", "psiProcessTargetDS",
    "psiDoubleMaskDS", "psiExportMatchedIndicesDS",
    "psiComputeCommonIndicesDS", "psiExportCommonIndicesDS",
    "psiAlignmentManifestDS", "psiMatchAndAlignDS", "psiSelfAlignDS",
    "psiFilterCommonDS", "psiGetMatchedIndicesDS",
    "psiPaddedExactTransportDS")
  expect_true(all(padded %in% .dsvert_disclosure_safe_remote_methods))
  expect_false(any(legacy %in% .dsvert_disclosure_safe_remote_methods))
  expect_true(all(padded %in% getNamespaceExports("dsVert")))
  expect_false(any(legacy %in% getNamespaceExports("dsVert")))
  expect_error(
    psiPaddedAttestationDS("protected"),
    "alignment attestation unavailable")
})


test_that("every registered data/session method crosses the central gate", {
  description <- read.dcf(system.file("DESCRIPTION", package = "dsVert"))
  registered <- c(
    trimws(strsplit(description[1L, "AggregateMethods"], ",", fixed = TRUE)[[1L]]),
    trimws(strsplit(description[1L, "AssignMethods"], ",", fixed = TRUE)[[1L]]))
  registered <- registered[!grepl("=", registered, fixed = TRUE)]
  namespace <- asNamespace("dsVert")

  namespace_names <- ls(namespace, all.names = TRUE)
  call_cache <- new.env(parent = emptyenv())
  walk <- function(name, seen = character()) {
    if (name %in% seen || !exists(name, namespace, inherits = FALSE)) {
      return(seen)
    }
    value <- get(name, namespace, inherits = FALSE)
    if (!is.function(value)) return(seen)
    seen <- c(seen, name)
    if (!exists(name, call_cache, inherits = FALSE)) {
      call_cache[[name]] <- tryCatch(
        codetools::findGlobals(value, merge = FALSE)$functions,
        error = function(e) character())
    }
    globals <- call_cache[[name]]
    for (global in intersect(globals, namespace_names)) {
      seen <- walk(global, seen)
    }
    seen
  }

  metadata_only <- c(
    "mpcCleanupDS", "dsvertIdentityPkDS",
    "dsvertNumericPolicyDS", "dsvertSecurityProfileDS",
    "dsvertTransportProbeDS", "dsvertBeaverPolicyDS")
  for (method in setdiff(registered, metadata_only)) {
    calls <- walk(method)
    expect_true(
      any(c(".S", ".validate_data_name",
            ".dsvert_enforce_release_mode") %in% calls),
      info = paste(method, "does not cross a centrally gated boundary"))
  }

  present <- registered[vapply(
    registered, exists, logical(1L), envir = namespace,
    mode = "function", inherits = FALSE)]
  guarded <- vapply(present, function(method) {
    identical(
      attr(get(method, envir = namespace, inherits = FALSE),
           "dsvert.guarded.entrypoint"),
      method)
  }, logical(1L))
  expect_true(all(guarded),
              info = paste(names(guarded)[!guarded], collapse = ", "))
})

test_that("the load-time gate preserves the entrypoint call frame", {
  description <- tempfile("dsvert-gate-description-")
  withr::defer(unlink(description))
  writeLines(c(
    "Package: dsVert",
    "AggregateMethods: frameProbeDS",
    "AssignMethods:"), description)

  namespace <- new.env(parent = baseenv())
  namespace$events <- character()
  gate <- function(entry) {
    events <<- c(events, paste0("gate:", entry))
    invisible(entry)
  }
  probe <- function() {
    events <<- c(events, "body")
    parent.frame()
  }
  environment(gate) <- namespace
  environment(probe) <- namespace
  namespace$.dsvert_enforce_release_mode <- gate
  namespace$frameProbeDS <- probe
  original_formals <- formals(namespace$frameProbeDS)
  original_environment <- environment(namespace$frameProbeDS)

  expect_invisible(
    .dsvert_guard_remote_entrypoints(namespace, description))
  expect_identical(formals(namespace$frameProbeDS), original_formals)
  expect_identical(environment(namespace$frameProbeDS), original_environment)

  caller <- new.env(parent = baseenv())
  caller$frameProbeDS <- namespace$frameProbeDS
  expect_identical(evalq(frameProbeDS(), envir = caller), caller)
  expect_identical(namespace$events, c("gate:frameProbeDS", "body"))

  lockEnvironment(namespace, bindings = TRUE)
  expect_invisible(
    .dsvert_guard_remote_entrypoints(namespace, description))

  sealed <- new.env(parent = baseenv())
  sealed_gate <- function(entry) invisible(entry)
  sealed_probe <- function() parent.frame()
  environment(sealed_gate) <- sealed
  environment(sealed_probe) <- sealed
  sealed$.dsvert_enforce_release_mode <- sealed_gate
  sealed$frameProbeDS <- sealed_probe
  lockEnvironment(sealed, bindings = TRUE)
  expect_error(
    .dsvert_guard_remote_entrypoints(sealed, description),
    "after namespace sealing")
})

test_that("registered aggregate and share operations use custodian thresholds", {
  .dsvert_test_set_remote_gate("disclosure_safe")
  on.exit(.dsvert_test_set_remote_gate("compatibility_tests"), add = TRUE)
  withr::local_options(nfilter.tab = 3, nfilter.subset = 3)
  D <- data.frame(x = seq_len(10L))
  expect_equal(getObsCountDS("D")$n_obs, 10L)
  profile <- dsvertSecurityProfileDS()
  expect_identical(profile$release_mode, "nfilter")
  expect_identical(profile$disclosure_settings$nfilter.tab, 3)
  expect_invisible(.dsvert_test_production_gate("k2GradientR1DS"))
  expect_error(.dsvert_test_production_gate("unregisteredDS"), "Unregistered")
  D <- D[1:2,,drop=FALSE]
  expect_error(getObsCountDS("D"), "nfilter")
})

test_that("an aggregate refusal destroys all local session outputs", {
  .dsvert_test_set_remote_gate("disclosure_safe")
  on.exit(.dsvert_test_set_remote_gate("compatibility_tests"), add = TRUE)
  withr::local_options(nfilter.tab = 3, nfilter.subset = 3)
  sid <- "guard-refusal-test"
  state <- .S(sid)
  state$small <- jsonlite::base64_enc(raw(16L))
  state$.pending_result <- "must disappear on refusal"
  expect_error(k2BeaverSumShareDS("small", sid, ring = "ring63"), "nfilter")
  expect_length(ls(state, all.names=TRUE), 0L)
  expect_false(exists(sid, envir=.session_storage(), inherits=FALSE))
})
