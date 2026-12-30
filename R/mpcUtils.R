.DSVERT_MPC_RUNTIME_VERSION <- "1.4.2.9002"
.DSVERT_MPC_API_VERSION <- "4.11.0"
.DSVERT_MPC_RUNTIME_PROTOCOL <- "dsvert-mpc-runtime-v1"
.DSVERT_MPC_RUNTIME_SCHEMA <- 1L
.DSVERT_MPC_PACKAGED_PATHS <- c(
  "darwin-amd64/dsvert-mpc",
  "darwin-arm64/dsvert-mpc",
  "linux-amd64/dsvert-mpc",
  "windows-amd64/dsvert-mpc.exe")
.dsvert_mpc_integrity_cache <- new.env(parent = emptyenv())
.dsvert_mpc_compatibility_cache <- new.env(parent = emptyenv())

.dsvert_mpc_runtime_error <- function(detail) {
  stop("Incompatible dsvert-mpc runtime: ", detail, call. = FALSE)
}

.dsvert_mpc_runtime_exact_names <- function(value, expected) {
  is.list(value) && !is.null(names(value)) && !anyNA(names(value)) &&
    !anyDuplicated(names(value)) &&
    identical(sort(names(value), method = "radix"),
              sort(expected, method = "radix"))
}

.dsvert_mpc_validate_feature <- function(value, capability_id,
                                         protocol_version, commands,
                                         operations,
                                         core_operations = NULL,
                                         optional_core_operations = NULL) {
  expected <- c("available", "capability_id", "protocol_version",
                "commands", "operations")
  if (!is.null(core_operations)) expected <- c(expected, "core_operations")
  .dsvert_mpc_runtime_exact_names(value, expected) &&
    identical(value$available, TRUE) &&
    identical(value$capability_id, capability_id) &&
    identical(value$protocol_version, protocol_version) &&
    identical(as.character(value$commands), commands) &&
    identical(as.character(value$operations), operations) &&
    (is.null(core_operations) || {
      observed <- as.character(value$core_operations)
      identical(observed, core_operations) ||
        (!is.null(optional_core_operations) &&
           identical(observed, optional_core_operations))
    })
}

#' Validate the deterministic Go runtime compatibility manifest
#' @param value Parsed runtime manifest.
#' @return The validated manifest.
#' @keywords internal
.dsvert_mpc_validate_runtime_manifest <- function(value) {
  expected <- c("schema_version", "protocol_version", "runtime_version",
                "api_version", "capabilities")
  valid_top <- .dsvert_mpc_runtime_exact_names(value, expected)
  valid_schema <- valid_top && is.numeric(value$schema_version) &&
    length(value$schema_version) == 1L && !is.na(value$schema_version) &&
    is.finite(value$schema_version) &&
    value$schema_version == .DSVERT_MPC_RUNTIME_SCHEMA
  if (!valid_top || !valid_schema ||
      !identical(value$protocol_version, .DSVERT_MPC_RUNTIME_PROTOCOL) ||
      !identical(value$runtime_version, .DSVERT_MPC_RUNTIME_VERSION) ||
      !identical(value$api_version, .DSVERT_MPC_API_VERSION)) {
    .dsvert_mpc_runtime_error("unsupported manifest schema or API version")
  }
  feature <- value$capabilities$alignment
  if (!.dsvert_mpc_validate_feature(feature, "alignment_v2", "dsvert-alignment-v2",
      c("service-key","trust","federation","alignment"),
      c("public-key","trusted-list","signed-session","match","restore"))) {
    .dsvert_mpc_runtime_error("required alignment capability is absent")
  }

  value
}

#' Probe and validate the deterministic Go runtime compatibility manifest
#' @return The validated manifest.
#' @keywords internal
.dsvert_mpc_binary_identity <- function(bin_path) {
  info <- file.info(bin_path)
  if (nrow(info) != 1L || is.na(info$size) || isTRUE(info$isdir) ||
      is.na(info$mtime) || is.na(info$ctime)) {
    .dsvert_mpc_runtime_error("the selected runtime is not a regular file")
  }
  list(
    cache_key = normalizePath(bin_path, mustWork = TRUE),
    stamp = c(
      as.character(info$size),
      format(info$mtime, "%Y-%m-%dT%H:%M:%OS6", tz = "UTC"),
      format(info$ctime, "%Y-%m-%dT%H:%M:%OS6", tz = "UTC")))
}

.dsvert_mpc_cached_manifest <- function(identity) {
  if (!exists(identity$cache_key, envir = .dsvert_mpc_compatibility_cache,
              inherits = FALSE)) {
    return(NULL)
  }
  cached <- get(identity$cache_key, envir = .dsvert_mpc_compatibility_cache,
                inherits = FALSE)
  if (is.list(cached) && identical(cached$stamp, identity$stamp) &&
      is.list(cached$manifest)) {
    return(cached$manifest)
  }
  rm(list = identity$cache_key, envir = .dsvert_mpc_compatibility_cache)
  NULL
}

.dsvert_mpc_runtime_manifest <- function() {
  identity <- tryCatch(
    .dsvert_mpc_binary_identity(.findMpcBinary()),
    error = function(e) NULL)
  if (is.null(identity)) {
    .dsvert_mpc_runtime_error(
      "the required runtime-capabilities command is unavailable")
  }
  cached <- .dsvert_mpc_cached_manifest(identity)
  if (!is.null(cached)) return(cached)

  value <- tryCatch(
    .callMpcTool("runtime-capabilities", list()),
    error = function(e) NULL)
  if (is.null(value)) {
    .dsvert_mpc_runtime_error(
      "the required runtime-capabilities command is unavailable")
  }
  manifest <- .dsvert_mpc_validate_runtime_manifest(value)
  post_identity <- tryCatch(
    .dsvert_mpc_binary_identity(.findMpcBinary()),
    error = function(e) NULL)
  if (is.null(post_identity) ||
      !identical(post_identity$cache_key, identity$cache_key) ||
      !identical(post_identity$stamp, identity$stamp)) {
    .dsvert_mpc_runtime_error(
      "the selected runtime changed during capability validation")
  }
  assign(identity$cache_key,
         list(stamp = identity$stamp, manifest = manifest),
         envir = .dsvert_mpc_compatibility_cache)
  manifest
}

#' Require named Go runtime capabilities before advertising readiness
#' @param capabilities Character vector of required capability names.
#' @return The validated manifest.
#' @keywords internal
.dsvert_mpc_require_capabilities <- function(capabilities) {
  known <- c("alignment", "exact_gc", "typed_source_stream")
  if (!is.character(capabilities) || !length(capabilities) ||
      anyNA(capabilities) || anyDuplicated(capabilities) ||
      length(setdiff(capabilities, known))) {
    stop("Invalid dsvert-mpc capability requirement", call. = FALSE)
  }
  manifest <- .dsvert_mpc_runtime_manifest()
  if (any(!vapply(capabilities, function(name) {
    identical(manifest$capabilities[[name]]$available, TRUE)
  }, logical(1L)))) {
    .dsvert_mpc_runtime_error("a required capability is unavailable")
  }
  manifest
}

.dsvert_mpc_require_compatible_binary <- function(bin_path) {
  identity <- .dsvert_mpc_binary_identity(bin_path)
  cached <- .dsvert_mpc_cached_manifest(identity)
  if (!is.null(cached)) {
    return(invisible(cached))
  }
  manifest <- .dsvert_mpc_require_capabilities("alignment")
  cached <- .dsvert_mpc_cached_manifest(identity)
  if (is.null(cached) || !identical(cached, manifest)) {
    .dsvert_mpc_runtime_error(
      "the validated capability manifest belongs to a different runtime")
  }
  invisible(manifest)
}

# ---------------------------------------------------------------------------
# Disclosure Control Settings (following dsBase pattern)
# ---------------------------------------------------------------------------
# dsBase uses listDisclosureSettingsDS() with a two-tier fallback:
#   getOption("nfilter.glm") -> getOption("default.nfilter.glm")
# We follow the same pattern so Opal administrators can override per-profile.
# Defaults are declared in DESCRIPTION (Options section).
# ---------------------------------------------------------------------------

#' @title MPC Utility Functions
#' @description Internal utility functions for calling the dsvert-mpc Go binary
#'   and handling base64/base64url encoding conversions.
#'
#' @details
#' \subsection{Why base64url?}{
#' DataSHIELD passes function arguments through R's parser on the Opal/Rock
#' server. Standard base64 contains \code{+} and \code{/} characters that
#' R's parser can misinterpret in long strings (particularly in function
#' call arguments). Base64url replaces these with \code{-} and \code{_},
#' which are safe. All data is converted to base64url for transit between
#' client and server, then back to standard base64 before passing to the
#' Go binary (which uses Go's standard base64 library).
#' }
#'
#' \subsection{File-based I/O}{
#' The \code{.callMpcTool} function uses private per-invocation files below
#' the configured Rock state root (not stdin/stdout pipes) for JSON I/O
#' because encrypted data can be hundreds of KB.
#' Pipe-based I/O can cause R's C stack to overflow with large outputs.
#' }
#'
#' Check GLM disclosure controls (saturated model + binary variables)
#'
#' Checks two disclosure risks following dsBase glmDS1/glmDS2 pattern:
#' \enumerate{
#'   \item \strong{Model saturation}: Blocks if \code{p > nfilter.glm * n},
#'     preventing models where the number of parameters approaches the number
#'     of observations (risk of individual data reconstruction).
#'   \item \strong{Binary variable small cells}: For any binary variable
#'     (response or predictor), blocks if the smaller category has fewer than
#'     \code{nfilter.tab} observations.
#' }
#'
#' @param X Numeric matrix. Design matrix (n x p).
#' @param y Numeric vector. Response variable (optional, NULL to skip y check).
#' @param p_total Integer. Total number of parameters across ALL servers in the
#'   vertical partition. If NULL, uses ncol(X).
#' @return TRUE if all checks pass, otherwise stops with error.
#' @keywords internal
.check_glm_disclosure <- function(X, y = NULL, p_total = NULL) {
  if (!is.matrix(X) || !is.numeric(X)) stop("Invalid local design matrix", call. = FALSE)
  if (!is.null(y) && length(y) != nrow(X)) stop("Invalid local response", call. = FALSE)
  frame <- as.data.frame(X)
  response <- NULL
  if (!is.null(y)) {
    response <- make.unique(c(names(frame), ".dsvert_response"))[[ncol(frame) + 1L]]
    frame[[response]] <- y
  }
  .dsvert_guard_model(frame, if (is.null(p_total)) ncol(X) else p_total,
                      response = response)
  TRUE
}

#' Validate that a data_name is a safe R identifier
#'
#' Prevents expression injection when resolving server-side data by ensuring
#' data_name contains only letters, digits, dots, and underscores.
#'
#' @param data_name Character. Name to validate.
#' @return TRUE if valid, otherwise stops with an error.
#' @keywords internal
.validate_data_name <- function(data_name) {
  .dsvert_enforce_release_mode()
  .validate_data_name_syntax(data_name)
}

# Pure syntax validation for custodian-owned descriptors. Data/session lookup
# must continue through .validate_data_name and its remote endpoint guard.
.validate_data_name_syntax <- function(data_name) {
  if (!is.character(data_name) || length(data_name) != 1) {
    stop("data_name must be a single character string", call. = FALSE)
  }
  if (!grepl("^[a-zA-Z._][a-zA-Z0-9._]*$", data_name)) {
    stop("Invalid data_name: must be a valid R identifier (letters, digits, dots, underscores)",
         call. = FALSE)
  }
  TRUE
}

#' Resolve a data frame by name, checking session storage first
#' @param data_name Character. Name of the data frame to find.
#' @param env Environment to search if not found in session storage (typically parent.frame() of caller).
#' @param session_id Character or NULL. Session identifier for session-scoped storage.
#' @return The data frame
#' @keywords internal
.resolveData <- function(data_name, env, session_id = NULL) {
  .validate_data_name(data_name)
  ss <- .S(session_id)
  if (!is.null(ss$std_data_name) &&
      data_name == ss$std_data_name &&
      !is.null(ss$std_data)) {
    return(ss$std_data)
  }
  get(data_name, envir = env)
}

#' Convert base64url to standard base64
#' @description Converts base64url encoding (URL-safe) to standard base64.
#'   This is needed because R's parser on Opal/Rock has issues with "/" and "+"
#'   characters in long strings passed as function parameters.
#' @param x Character string in base64url encoding
#' @return Character string in standard base64 encoding
#' @keywords internal
.base64url_to_base64 <- function(x) {
  # Replace URL-safe characters with standard base64
  x <- gsub("-", "+", x, fixed = TRUE)
  x <- gsub("_", "/", x, fixed = TRUE)

  # Add padding if needed
  padding_needed <- (4 - nchar(x) %% 4) %% 4
  if (padding_needed > 0) {
    x <- paste0(x, paste(rep("=", padding_needed), collapse = ""))
  }

  x
}

#' Convert standard base64 to base64url
#' @description Converts standard base64 to base64url encoding (URL-safe).
#' @param x Character string in standard base64 encoding
#' @return Character string in base64url encoding
#' @keywords internal
base64_to_base64url <- function(x) {
  # Replace standard base64 characters with URL-safe ones
  x <- gsub("+", "-", x, fixed = TRUE)
  x <- gsub("/", "_", x, fixed = TRUE)
  # Remove padding
  x <- gsub("=", "", x, fixed = TRUE)
  x
}

#' Read and validate the packaged dsvert-mpc checksum manifest
#' @param bin_root Root of the packaged `inst/bin` tree.
#' @return Named character vector of expected SHA-256 digests.
#'
#' @keywords internal
.dsvert_mpc_packaged_checksums <- function(bin_root) {
  checksum_path <- file.path(bin_root, "SHA256SUMS")
  if (!file.exists(checksum_path) || isTRUE(file.info(checksum_path)$isdir) ||
      nzchar(Sys.readlink(checksum_path))) {
    stop("dsvert-mpc packaged binary integrity check failed: missing regular ",
         "SHA256SUMS manifest", call. = FALSE)
  }
  lines <- readLines(checksum_path, warn = FALSE, encoding = "bytes")
  valid <- length(lines) >= 1L && length(lines) <= length(.DSVERT_MPC_PACKAGED_PATHS) &&
    all(grepl("^[0-9a-f]{64}  [A-Za-z0-9._/-]+$", lines))
  if (!valid) {
    stop("dsvert-mpc packaged binary integrity check failed: malformed ",
         "SHA256SUMS manifest", call. = FALSE)
  }
  hashes <- substr(lines, 1L, 64L)
  paths <- substring(lines, 67L)
  if (anyDuplicated(paths) ||
      !identical(paths, .DSVERT_MPC_PACKAGED_PATHS[.DSVERT_MPC_PACKAGED_PATHS %in% paths])) {
    stop("dsvert-mpc packaged binary integrity check failed: unexpected ",
         "SHA256SUMS entries", call. = FALSE)
  }
  stats::setNames(hashes, paths)
}

#' Verify one packaged runtime artifact against its release checksum
#' @param bin_path Resolved path to the runtime executable.
#' @param bin_root Root of the packaged `inst/bin` tree.
#' @param relative_path Canonical platform-relative artifact path.
#' @return `TRUE` invisibly after successful verification.
#' @keywords internal
.dsvert_mpc_verify_packaged_binary <- function(bin_path, bin_root,
                                                relative_path) {
  if (!is.character(relative_path) || length(relative_path) != 1L ||
      !relative_path %in% .DSVERT_MPC_PACKAGED_PATHS) {
    stop("dsvert-mpc packaged binary integrity check failed: unsupported ",
         "artifact path", call. = FALSE)
  }
  expected_path <- file.path(bin_root, relative_path)
  if (!file.exists(bin_path) || isTRUE(file.info(bin_path)$isdir) ||
      nzchar(Sys.readlink(bin_path)) ||
      !identical(normalizePath(bin_path, mustWork = TRUE),
                 normalizePath(expected_path, mustWork = TRUE))) {
    stop("dsvert-mpc packaged binary integrity check failed: artifact is ",
         "missing, non-regular, or outside its package path", call. = FALSE)
  }
  checksums <- .dsvert_mpc_packaged_checksums(bin_root)
  if (!relative_path %in% names(checksums))
    stop("dsvert-mpc binary integrity manifest lacks this platform", call. = FALSE)
  expected <- unname(checksums[[relative_path]])
  checksum_path <- file.path(bin_root, "SHA256SUMS")
  bin_info <- file.info(bin_path)
  checksum_info <- file.info(checksum_path)
  stamp <- c(
    expected,
    as.character(bin_info$size),
    format(bin_info$mtime, "%Y-%m-%dT%H:%M:%OS6", tz = "UTC"),
    format(bin_info$ctime, "%Y-%m-%dT%H:%M:%OS6", tz = "UTC"),
    as.character(checksum_info$size),
    format(checksum_info$mtime, "%Y-%m-%dT%H:%M:%OS6", tz = "UTC"),
    format(checksum_info$ctime, "%Y-%m-%dT%H:%M:%OS6", tz = "UTC"))
  cache_key <- normalizePath(bin_path, mustWork = TRUE)
  cached <- if (exists(cache_key, envir = .dsvert_mpc_integrity_cache,
                       inherits = FALSE)) {
    get(cache_key, envir = .dsvert_mpc_integrity_cache, inherits = FALSE)
  } else {
    NULL
  }
  if (is.list(cached) && identical(cached$stamp, stamp)) {
    return(invisible(TRUE))
  }
  actual <- tolower(digest::digest(
    file = bin_path, algo = "sha256", serialize = FALSE))
  if (!identical(actual, expected)) {
    if (exists(cache_key, envir = .dsvert_mpc_integrity_cache,
               inherits = FALSE)) {
      rm(list = cache_key, envir = .dsvert_mpc_integrity_cache)
    }
    stop("dsvert-mpc packaged binary integrity check failed: SHA-256 ",
         "mismatch", call. = FALSE)
  }
  assign(cache_key, list(stamp = stamp),
         envir = .dsvert_mpc_integrity_cache)
  invisible(TRUE)
}

#' Find the dsvert-mpc binary
#'
#' Explicit administrator/development overrides are not release artifacts and
#' therefore are not listed in package SHA256SUMS; operational calls still
#' require their compatible runtime manifest. Binaries discovered under an
#' installed or source package must pass both checksum and runtime-manifest
#' validation.
#'
#' @return Path to the dsvert-mpc binary
#' @keywords internal
.findMpcBinary <- function() {
  # Determine platform-specific binary name
  os <- .Platform$OS.type
  if (os == "windows") {
    binary_name <- "dsvert-mpc.exe"
  } else {
    binary_name <- "dsvert-mpc"
  }

  # Check architecture for macOS (arm64 vs amd64)
  arch <- Sys.info()["machine"]
  if (Sys.info()["sysname"] == "Darwin") {
    if (arch == "arm64") {
      subdir <- "darwin-arm64"
    } else {
      subdir <- "darwin-amd64"
    }
  } else if (os == "windows") {
    subdir <- "windows-amd64"
  } else {
    subdir <- "linux-amd64"
  }

  bin_path <- ""
  packaged_root <- NULL
  relative_path <- file.path(subdir, binary_name)

  # Development harnesses can supply an executable path outside R options.
  bin_path <- Sys.getenv("DSVERT_MPC_BINARY", unset = "")
  if (nzchar(bin_path) && (!file.exists(bin_path) || isTRUE(file.info(bin_path)$isdir)))
    stop("The native worker executable is unavailable", call. = FALSE)

  # Look for binary in package installation (platform-specific)
  if (bin_path == "" || !file.exists(bin_path)) {
    tryCatch({
      root <- system.file("bin", package = "dsVert")
      candidate <- if (nzchar(root)) file.path(root, relative_path) else ""
      if (nzchar(candidate) && file.exists(candidate)) {
        bin_path <- candidate
        packaged_root <- root
      }
    }, error = function(e) {})
  }

  # Fallback: look in development locations
  if (bin_path == "" || !file.exists(bin_path)) {
    # Try relative to this file (for development)
    dev_roots <- c(
      file.path(getwd(), "inst", "bin"),
      file.path(dirname(getwd()), "dsVert", "inst", "bin")
    )

    for (root in dev_roots) {
      candidate <- file.path(root, relative_path)
      if (file.exists(candidate)) {
        bin_path <- candidate
        packaged_root <- root
        break
      }
    }
  }

  if (bin_path == "" || !file.exists(bin_path)) {
    stop(
      "dsvert-mpc binary not found. ",
      "The MPC functionality requires the compiled Go binary.\n",
      "Expected location: inst/bin/", subdir, "/", binary_name, "\n",
      "Reinstall the server package with its native runtime.",
      call. = FALSE
    )
  }

  # Installation permissions are part of the release artifact. Never mutate
  # them at runtime: a non-executable helper is an invalid deployment.
  if (os != "windows" && file.access(bin_path, mode = 1L) != 0L) {
    stop("dsvert-mpc binary is not executable", call. = FALSE)
  }

  if (!is.null(packaged_root)) {
    .dsvert_mpc_verify_packaged_binary(
      bin_path, packaged_root, gsub("\\\\", "/", relative_path))
  }

  return(bin_path)
}

#' Call dsvert-mpc with JSON input
#'
#' @param input_data List that will be converted to JSON input
#' @return Parsed JSON output from dsvert-mpc
#' @keywords internal
.dsvert_mpc_encode_json <- function(input_data) {
  if (!is.list(input_data)) {
    stop("dsvert-mpc input_data must be a list", call. = FALSE)
  }
  as.character(jsonlite::toJSON(
    input_data, auto_unbox = TRUE, null = "null", digits = 17))
}

#' @keywords internal
.dsvert_mpc_invocation_root <- function() {
  root <- file.path(.dsvert_session_storage_root(), "mpc-invocations-v1")
  if (!dir.exists(root) && !dir.create(root, recursive = FALSE,
                                       showWarnings = FALSE, mode = "0700")) {
    stop("Could not create the private dsvert-mpc invocation root",
         call. = FALSE)
  }
  if (.dsvert_path_is_link(root)) {
    stop("The private dsvert-mpc invocation root must not be a symbolic link",
         call. = FALSE)
  }
  Sys.chmod(root, mode = "0700")
  if (!.dsvert_private_mode(root, directory = TRUE)) {
    stop("The private dsvert-mpc invocation root must be owner-only",
         call. = FALSE)
  }
  normalizePath(root, winslash = "/", mustWork = TRUE)
}

#' @keywords internal
.dsvert_mpc_private_file <- function(path) {
  if (.dsvert_path_is_link(path) || !file.exists(path) ||
      isTRUE(file.info(path)$isdir) ||
      !.dsvert_private_mode(path, directory = FALSE)) {
    return(FALSE)
  }
  if (identical(.Platform$OS.type, "unix") && !identical(
      tryCatch(.dsvert_link_count(path), error = function(e) NA_real_),
      1)) {
    return(FALSE)
  }
  TRUE
}

#' @keywords internal
#' @keywords internal
.dsvert_mpc_private_invocation_dir <- function(
    root = .dsvert_mpc_invocation_root()) {
  for (attempt in seq_len(8L)) {
    path <- tempfile("call-", tmpdir = root)
    if (!dir.create(path, showWarnings = FALSE, mode = "0700")) next
    Sys.chmod(path, mode = "0700")
    if (!.dsvert_path_is_link(path) &&
        .dsvert_private_mode(path, directory = TRUE) &&
        identical(dirname(normalizePath(path, winslash = "/", mustWork = TRUE)),
                  root)) {
      return(path)
    }
    if (!.dsvert_path_is_link(path)) unlink(path, force = TRUE)
    stop("Could not create a safe private dsvert-mpc invocation directory",
         call. = FALSE)
  }
  stop("Could not create a private dsvert-mpc invocation directory",
       call. = FALSE)
}

#' @keywords internal
.dsvert_mpc_remove_private_invocation_dir <- function(path, root) {
  if (!is.character(path) || length(path) != 1L || is.na(path) ||
      !is.character(root) || length(root) != 1L || is.na(root) ||
      !dir.exists(path) || .dsvert_path_is_link(path) ||
      !.dsvert_private_mode(path, directory = TRUE)) {
    return(invisible(NULL))
  }
  if (!identical(dirname(normalizePath(path, winslash = "/", mustWork = TRUE)),
                 root)) {
    return(invisible(NULL))
  }
  unlink(path, recursive = TRUE, force = TRUE)
  invisible(NULL)
}

#' @keywords internal
.callMpcTool <- function(command, input_data, simplify_output = TRUE) {
  if (!is.character(command) || length(command) != 1L || is.na(command) ||
      !grepl("^[a-z0-9][a-z0-9-]{0,63}$", command)) {
    stop("Invalid dsvert-mpc command name", call. = FALSE)
  }
  if (!is.list(input_data)) {
    stop("dsvert-mpc input_data must be a list", call. = FALSE)
  }
  if (!is.logical(simplify_output) || length(simplify_output) != 1L ||
      is.na(simplify_output)) {
    stop("Invalid dsvert-mpc simplify_output", call. = FALSE)
  }
  bin_path <- .findMpcBinary()
  # The manifest command is the bootstrap root and is validated by its caller.
  # Every operational command is otherwise version/capability-gated. The
  # successful probe is cached against the executable's filesystem identity.
  if (!identical(command, "runtime-capabilities")) {
    .dsvert_mpc_require_compatible_binary(bin_path)
  }

  if (command %in% c("cross","chain")) {
    if (!is.null(input_data$Values)) input_data$Values <- .mpc_binary_values(input_data$Values)
    if (!is.null(input_data$Weights)) input_data$Weights <- lapply(input_data$Weights, .mpc_binary_values)
  }
  .dsvert_mpc_worker_call(bin_path, command, input_data, simplify_output)
}

.mpc_binary_values <- function(values) {
  if (!is.numeric(values) || !is.null(dim(values)) || any(!is.finite(values)))
    stop("Local model vectors must contain finite numeric values", call. = FALSE)
  jsonlite::base64_enc(writeBin(as.double(values), raw(), size=8L, endian="little"))
}

#' Check if a compatible MPC runtime is available
#'
#' Availability requires the exact runtime manifest, API version, exact-GC capability contract, and (for packaged artifacts) SHA-256 checksum
#' expected by this package. Mere file existence is not sufficient.
#' The checksum detects release-packaging drift; it is not a signature and
#' cannot defend against an administrator replacing both artifact and manifest.
#'
#' @return TRUE if a compatible dsvert-mpc runtime is available, FALSE otherwise
#' @export
mpcAvailable <- function() {
  tryCatch({
    .dsvert_mpc_require_capabilities("alignment")
    TRUE
  }, error = function(e) {
    FALSE
  })
}

#' Get MPC tool version
#'
#' Reads the validated compatibility manifest and fails closed when the
#' runtime API does not match this package.
#'
#' @return Compatible version string of dsvert-mpc
#' @keywords internal
mpcVersion <- function() {
  .dsvert_mpc_runtime_manifest()$runtime_version
}

# ============================================================================
# Column Discovery (Smart UX)
# ============================================================================

#' List the column names of a server-side data frame
#'
#' Used for mapping model variables to their custodian. No row values are returned.
#' @param data_name Character data-frame symbol in the DataSHIELD session.
#' @return A list with the character vector named columns.
#' @export
dsvertColNamesDS <- function(data_name) {
  .validate_data_name(data_name)
  data <- .aligned_data(data_name, parent.frame())
  if (!is.data.frame(data)) stop("Expected a data frame", call. = FALSE)
  list(columns = names(data))
}

#' Legacy in-place NA omission helper
#'
#' Compatibility helper that performs `complete.cases()` on selected columns
#' and mutates the named server-side data frame. It is retained for existing
#' deployments but is no longer registered as a product AggregateMethod and is
#' not used by `ds.psiAlign()`. PSI now applies its explicit missing-data policy
#' inside the protocol without modifying the source table.
#'
#' Equivalent to R's na.action = na.omit in glm().
#'
#' @param data_name Character. Name of the data frame.
#' @param vars Character vector. Column names to check for NAs.
#'   If NULL, checks all columns except id/patient_id.
#' @return List with n_before, n_after, n_dropped.
dsvertNaOmitDS <- function(data_name, vars = NULL) {
  .validate_data_name(data_name)
  d <- get(data_name, envir = parent.frame(), inherits = TRUE)
  if (!is.data.frame(d)) stop(paste0("'", data_name, "' is not a data frame"), call. = FALSE)
  n_before <- nrow(d)
  check_vars <- if (!is.null(vars)) intersect(vars, names(d))
                else setdiff(names(d), c("id", "patient_id"))
  if (length(check_vars) > 0) {
    complete <- complete.cases(d[, check_vars, drop = FALSE])
    d <- d[complete, , drop = FALSE]
  }
  assign(data_name, d, envir = parent.frame())
  list(n_before = n_before, n_after = nrow(d), n_dropped = n_before - nrow(d))
}

# ============================================================================
# Ed25519 Identity (Pinned Peers)
# ============================================================================

.dsvert_identity_test_mode <- function() {
  # Production code has no environment variable or R option that can weaken
  # identity persistence. Package tests replace this private binding only in
  # their already-loaded test namespace; that replacement is never installed.
  FALSE
}

# Private signing takes place inside the native worker.
.get_identity_keypair <- function() {
  value <- .callMpcTool("service-key", list(root = .dsvert_state_root()))
  list(identity_pk = value$identity_pk)
}

.sign_transport_pk <- function(transport_pk_b64, identity_sk_b64 = NULL) {
  .callMpcTool("service-key", list(root = .dsvert_state_root(),
    message = transport_pk_b64))$signature
}

#' Verify a peer's transport PK signature
#' @return Logical.
#' @keywords internal
.verify_peer_identity <- function(transport_pk_b64, identity_pk_b64, signature_b64) {
  result <- .callMpcTool("verify-transport", list(
    transport_pk = transport_pk_b64, identity_pk = identity_pk_b64,
    signature = signature_b64))
  isTRUE(result$valid)
}

#' Parse a security-sensitive Boolean option without fail-open coercion
#' @keywords internal
.dsvert_security_boolean <- function(value, what, default) {
  if (is.null(value)) return(default)
  if (length(value) != 1L || is.na(value))
    stop("Invalid ", what, ": expected TRUE or FALSE.", call. = FALSE)
  if (is.logical(value)) return(value)
  if (is.numeric(value) && is.finite(value) && value %in% c(0, 1))
    return(as.logical(value))
  if (is.character(value) && value %in% c("TRUE", "FALSE"))
    return(identical(value, "TRUE"))
  stop("Invalid ", what, ": expected TRUE or FALSE.", call. = FALSE)
}

#' Validate a consortium logical peer name
#' @keywords internal
.dsvert_validate_logical_peer_name <- function(name) {
  if (!is.character(name) || length(name) != 1L || is.na(name) ||
      nchar(name, type = "bytes") > 128L ||
      !grepl("^[A-Za-z0-9][A-Za-z0-9._-]*$", name)) {
    stop("Invalid logical peer name in trusted-peer configuration.",
         call. = FALSE)
  }
  name
}

# Read the custodian-configured local logical peer name, when present.
.dsvert_normalize_crypto_b64 <- function(value, expected_bytes, what) {
  if (!is.character(value) || length(value) != 1L || is.na(value) ||
      !nzchar(value) || grepl("[[:space:]]", value)) {
    stop("Invalid ", what, ".", call. = FALSE)
  }
  if (grepl("[+/]", value) && grepl("[-_]", value))
    stop("Invalid mixed-alphabet ", what, ".", call. = FALSE)
  if (!grepl("^[A-Za-z0-9+/_-]+={0,2}$", value) ||
      nchar(sub("=+$", "", value)) %% 4L == 1L) {
    stop("Invalid ", what, ".", call. = FALSE)
  }
  unpadded_url <- sub("=+$", "", value)
  unpadded_url <- gsub("+", "-", unpadded_url, fixed = TRUE)
  unpadded_url <- gsub("/", "_", unpadded_url, fixed = TRUE)
  decoded <- tryCatch(
    jsonlite::base64_dec(.base64url_to_base64(unpadded_url)),
    error = function(e) NULL
  )
  if (is.null(decoded) || length(decoded) != expected_bytes) {
    stop("Invalid ", what, " length.", call. = FALSE)
  }
  canonical <- base64_to_base64url(gsub(
    "[\r\n]", "", jsonlite::base64_enc(decoded)))
  if (!identical(canonical, unpadded_url))
    stop("Invalid or non-canonical ", what, ".", call. = FALSE)
  gsub("[\r\n]", "", jsonlite::base64_enc(decoded))
}

.DSVERT_PEER_NOT_RECOGNIZED_VERSION <-
  "DSVERT_PEER_NOT_RECOGNIZED_V1"

.dsvert_identity_fingerprint <- function(identity_pk) {
  canonical <- .dsvert_normalize_crypto_b64(
    identity_pk, 32L, "Ed25519 identity public key")
  digest::digest(
    jsonlite::base64_dec(canonical), algo = "sha256", serialize = FALSE)
}

.k2_enforce_K <- function(ss, expected_K, fn_name = NULL) {
  if (!is.null(ss$peer_transport_pks) &&
      length(ss$peer_transport_pks) + 1L != as.integer(expected_K)) {
    stop("K mismatch \u2014 server refuses cross-K primitive (",
         if (!is.null(fn_name)) paste0(fn_name, ": ") else "",
         "expected K=", as.integer(expected_K),
         ", got K=", length(ss$peer_transport_pks) + 1L, ")",
         call. = FALSE)
  }
  invisible(TRUE)
}
