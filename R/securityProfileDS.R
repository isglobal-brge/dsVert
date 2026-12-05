
.DSVERT_RELEASE_MODE <- "disclosure_safe"
.DSVERT_REMOTE_SURFACE_ID <- "dsvert"
.DSVERT_REMOTE_SURFACE_CONTRACT <- "dsvert-disclosure-safe-v1"
.DSVERT_REMOTE_SURFACE_ATTESTATION_OPTION <-
  "dsvert.remote_surface_attestation"
.DSVERT_REMOTE_SURFACE_ATTESTATION_ENV <-
  "DSVERT_REMOTE_SURFACE_ATTESTATION"
.dsvert_service_bootstrap_state <- new.env(parent = emptyenv())

.dsvert_ensure_service_state <- function() {
  if (isTRUE(.dsvert_identity_test_mode())) return(invisible(NULL))
  if (isTRUE(.dsvert_service_bootstrap_state$ready)) {
    return(invisible(NULL))
  }
  if (isTRUE(.dsvert_service_bootstrap_state$initializing)) {
    stop("Recursive dsVert service-state initialization was detected",
         call. = FALSE)
  }
  .dsvert_service_bootstrap_state$initializing <- TRUE
  on.exit({
    if (exists("initializing", envir = .dsvert_service_bootstrap_state,
               inherits = FALSE)) {
      rm("initializing", envir = .dsvert_service_bootstrap_state)
    }
  }, add = TRUE)
  .dsvert_initialize_service_state()
  .dsvert_service_bootstrap_state$ready <- TRUE
  invisible(NULL)
}

.dsvert_release_mode <- function() {
  .DSVERT_RELEASE_MODE
}

.dsvert_security_gate_state <- new.env(parent = emptyenv())

.dsvert_remote_function_registry <- function(refresh = FALSE) {
  if (!isTRUE(refresh) &&
      !is.null(.dsvert_security_gate_state$remote_functions)) {
    return(.dsvert_security_gate_state$remote_functions)
  }
  namespace <- environment(.dsvert_remote_function_registry)
  candidates <- ls(namespace, all.names = TRUE)
  candidates <- candidates[
    grepl("^[A-Za-z][A-Za-z0-9.]*DS$", candidates)]
  functions <- lapply(candidates, function(name) {
    value <- get(name, envir = namespace, inherits = FALSE)
    if (is.function(value)) value else NULL
  })
  keep <- !vapply(functions, is.null, logical(1L))
  functions <- functions[keep]
  names(functions) <- candidates[keep]
  .dsvert_security_gate_state$remote_functions <- functions
  functions
}

.dsvert_active_remote_methods <- function() {
  registry <- .dsvert_remote_function_registry()
  if (!length(registry)) return(character())
  active <- rev(lapply(seq_len(sys.nframe()), sys.function))
  for (fun in active) {
    matched <- names(registry)[vapply(
      registry, identical, logical(1L), fun)]
    if (length(matched)) return(matched)
  }
  character()
}

.dsvert_disclosure_safe_remote_methods <- character()

.dsvert_enforce_release_mode <- function(entry = NULL) {
  .dsvert_ensure_service_state()
  if (!is.null(entry) && !entry %in% .dsvert_disclosure_safe_remote_methods)
    stop("Unregistered remote method", call. = FALSE)
  invisible(TRUE)
}

.dsvert_registered_remote_methods <- function(description_path) {
  description <- read.dcf(description_path)
  fields <- intersect(c("AggregateMethods", "AssignMethods"),
                      colnames(description))
  methods <- unlist(lapply(fields, function(field) {
    trimws(strsplit(description[1L, field], ",", fixed = TRUE)[[1L]])
  }), use.names = FALSE)
  methods <- methods[nzchar(methods)]
  aliases <- methods[grepl("=", methods, fixed = TRUE)]
  if (length(aliases)) {
    stop(
      "Remote method aliases are forbidden because they bypass dsVert's ",
      "namespace entrypoint guard: ", paste(aliases, collapse = ", "),
      call. = FALSE)
  }
  unique(methods)
}

.dsvert_remote_surface_contract <- function(
    description_path = system.file("DESCRIPTION", package = "dsVert")) {
  if (!is.character(description_path) || length(description_path) != 1L ||
      is.na(description_path) || !file.exists(description_path)) {
    stop("The installed dsVert DESCRIPTION file is unavailable.",
         call. = FALSE)
  }
  description <- tryCatch(
    read.dcf(description_path),
    error = function(error) stop(
      "The installed dsVert DESCRIPTION file is invalid: ",
      conditionMessage(error), call. = FALSE))
  if (nrow(description) != 1L || !"Package" %in% colnames(description) ||
      is.na(description[1L, "Package"]) ||
      !identical(unname(trimws(description[1L, "Package"])), "dsVert")) {
    stop("The remote-surface contract does not belong to dsVert.",
         call. = FALSE)
  }

  parse_field <- function(field, type) {
    if (!field %in% colnames(description)) {
      return(data.frame(
        name = character(), type = character(), value = character(),
        stringsAsFactors = FALSE))
    }
    raw <- description[1L, field]
    if (is.na(raw)) {
      stop("The dsVert remote-surface contract contains a missing field.",
           call. = FALSE)
    }
    methods <- trimws(strsplit(raw, ",", fixed = TRUE)[[1L]])
    methods <- methods[nzchar(methods)]
    if (any(grepl("=", methods, fixed = TRUE))) {
      stop("Remote method aliases are forbidden.", call. = FALSE)
    }
    if (any(!grepl("^[A-Za-z][A-Za-z0-9.]*DS$", methods))) {
      stop("The dsVert remote-surface contract contains an invalid name.",
           call. = FALSE)
    }
    data.frame(
      name = methods, type = rep(type, length(methods)),
      value = paste0("dsVert::", methods), stringsAsFactors = FALSE)
  }

  contract <- rbind(
    parse_field("AggregateMethods", "aggregate"),
    parse_field("AssignMethods", "assign"))
  if (!nrow(contract)) {
    stop("The dsVert remote-surface allowlist is empty.", call. = FALSE)
  }
  if (anyDuplicated(contract$name) ||
      anyDuplicated(paste(contract$type, contract$name, sep = "\r"))) {
    stop("The dsVert remote-surface contract contains duplicate names.",
         call. = FALSE)
  }
  contract
}

.dsvert_remote_surface_attestation_expected <- function(
    description_path = system.file("DESCRIPTION", package = "dsVert")) {
  contract <- .dsvert_remote_surface_contract(description_path)
  contract <- contract[
    order(contract$type, contract$name, method = "radix"), , drop = FALSE]
  canonical <- paste(
    paste(contract$type, contract$name, contract$value, sep = "\x1f"),
    collapse = "\x1e")
  paste0(
    "dsvert-custodian-surface-attestation-v1:",
    .DSVERT_REMOTE_SURFACE_CONTRACT, ":",
    digest::digest(canonical, algo = "sha256", serialize = FALSE))
}

.dsvert_remote_surface_attestation_status <- function() {
  expected <- tryCatch(
    .dsvert_remote_surface_attestation_expected(),
    error = function(error) error)
  option_value <- getOption(
    .DSVERT_REMOTE_SURFACE_ATTESTATION_OPTION, default = NULL)
  environment_value <- Sys.getenv(
    .DSVERT_REMOTE_SURFACE_ATTESTATION_ENV, unset = NA_character_)
  option_present <- !is.null(option_value)
  environment_present <- !is.na(environment_value) &&
    nzchar(environment_value)
  scalar <- function(value) {
    is.character(value) && length(value) == 1L && !is.na(value) &&
      grepl(
        paste0(
          "^dsvert-custodian-surface-attestation-v1:",
          .DSVERT_REMOTE_SURFACE_CONTRACT, ":[0-9a-f]{64}$"),
        value)
  }
  configured_valid <- (!option_present || scalar(option_value)) &&
    (!environment_present || scalar(environment_value))
  configured <- c(
    if (option_present) option_value else character(),
    if (environment_present) environment_value else character())
  conflicting <- configured_valid && length(unique(configured)) > 1L
  attested <- !inherits(expected, "error") && configured_valid &&
    length(configured) > 0L && !conflicting &&
    identical(configured[[1L]], expected)
  state <- if (inherits(expected, "error")) {
    "server_contract_unavailable"
  } else if (!configured_valid) {
    "invalid_custodian_attestation"
  } else if (!length(configured)) {
    "missing_custodian_attestation"
  } else if (conflicting) {
    "conflicting_custodian_attestation"
  } else if (!attested) {
    "mismatched_custodian_attestation"
  } else {
    "verified_custodian_attestation"
  }
  list(attested = attested, state = state)
}

.dsvert_guard_remote_entrypoints <- function(namespace, description_path) {
  registered <- .dsvert_registered_remote_methods(description_path)
  if (!identical(get0(".dsvert_disclosure_safe_remote_methods", envir = namespace,
      inherits = FALSE), registered)) {
    if (environmentIsLocked(namespace))
      stop("Cannot install the dsVert remote-entrypoint security gate after namespace sealing.", call. = FALSE)
    assign(".dsvert_disclosure_safe_remote_methods", registered, envir = namespace)
  }
  namespace_ds <- ls(namespace, all.names = TRUE)
  namespace_ds <- namespace_ds[
    grepl("^[A-Za-z][A-Za-z0-9.]*DS$", namespace_ds)]
  namespace_ds <- namespace_ds[vapply(namespace_ds, function(name) {
    is.function(get(name, envir = namespace, inherits = FALSE))
  }, logical(1L))]
  methods <- unique(c(registered, namespace_ds))
  for (method in methods) {
    if (!exists(method, envir = namespace, inherits = FALSE)) next
    original <- get(method, envir = namespace, inherits = FALSE)
    if (!is.function(original) ||
        identical(attr(original, "dsvert.guarded.entrypoint"), method)) {
      next
    }
    guarded <- original
    body(guarded) <- substitute({
      .dsvert_entry_frame <- environment()
      withCallingHandlers({
        .dsvert_enforce_release_mode(METHOD)
        ORIGINAL_BODY
      }, error = function(error) {
        id <- get0("session_id", envir = .dsvert_entry_frame, inherits = FALSE)
        if (is.character(id) && length(id) == 1L && !is.na(id) && nzchar(id))
          tryCatch(.cleanup_session(id), error = function(cleanup_error) NULL)
      })
    }, list(METHOD = method, ORIGINAL_BODY = body(original)))
    attr(guarded, "dsvert.guarded.entrypoint") <- method

    if (environmentIsLocked(namespace) ||
        bindingIsLocked(method, namespace)) {
      stop(
        "Cannot install the dsVert remote-entrypoint security gate after ",
        "namespace sealing.", call. = FALSE)
    }
    assign(method, guarded, envir = namespace)
  }
  rm(list = ls(.dsvert_security_gate_state, all.names = TRUE),
     envir = .dsvert_security_gate_state)
  invisible(methods)
}

dsvertSecurityProfileDS <- function() {
  list(schema_version = 6L, release_mode = "nfilter",
       disclosure_settings = .dsvert_disclosure_settings(),
       peer_authentication_required = TRUE)
}
