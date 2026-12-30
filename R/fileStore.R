# Adaptive Session Storage (Memory + Disk)
#
# Transport blobs are stored adaptively: small objects stay in R memory and
# large opaque blobs go to a private session directory. Persistent secret keys
# always remain in memory; writing key material to a filesystem would widen the
# trust boundary and secure deletion cannot be guaranteed on journaling/CoW
# filesystems.
#
# Threshold: 50KB (nchar > 50000). This means:
#   - Small blobs (transport keys, party_id, ct_hashes): memory (~instant)
#   - Large blobs (encrypted shares, DCF keys, Beaver triples): disk
#   - Persistent keys: memory only
#
# Directory structure (created lazily, only when first large blob arrives):
#   <Rock state root>/transient-sessions-v1/dsvert_<session_id>/
#     blobs/   -- large transient blobs

# --- Session Directory ---

.validate_storage_component <- function(value, label) {
  if (!is.character(value) || length(value) != 1L || is.na(value) ||
      !nzchar(value) || nchar(value, type = "bytes") > 255L ||
      value %in% c(".", "..") ||
      !grepl("^[A-Za-z0-9._-]+$", value)) {
    stop("Invalid ", label,
         ": use 1-255 letters, digits, dots, underscores or hyphens",
         call. = FALSE)
  }
  invisible(TRUE)
}

.dsvert_session_storage_state_root <- function() {
  configured <- getOption(
    "dsvert.state_dir", getOption("default.dsvert.state_dir"))
  environment <- Sys.getenv("DSVERT_STATE_DIR", unset = "")
  rock_home <- Sys.getenv("ROCK_HOME", unset = "")
  if (isTRUE(.dsvert_identity_test_mode()) && is.null(configured) &&
      !nzchar(environment) && !nzchar(rock_home)) {
    return(file.path(tempdir(), "dsvert-test-state-v1"))
  }
  .dsvert_state_root()
}

.dsvert_session_storage_root <- function() {
  root <- .dsvert_session_storage_state_root()
  if (!is.character(root) || length(root) != 1L || is.na(root) ||
      !nzchar(root) || !grepl("^/", path.expand(root))) {
    stop("The private session storage root is unavailable", call. = FALSE)
  }
  root <- path.expand(root)
  if (!isTRUE(.dsvert_identity_test_mode())) {
    .dsvert_reject_ephemeral_or_library_path(
      root, "private session storage root")
  }
  if (!dir.exists(root) && !dir.create(root, recursive = TRUE,
                                       showWarnings = FALSE, mode = "0700")) {
    stop("Could not create the private session storage root", call. = FALSE)
  }
  if (.dsvert_path_is_link(root)) {
    stop("The private session storage root must not be a symbolic link",
         call. = FALSE)
  }
  Sys.chmod(root, mode = "0700")
  if (!.dsvert_private_mode(root, directory = TRUE)) {
    stop("The private session storage root must be owner-only", call. = FALSE)
  }
  root <- normalizePath(root, winslash = "/", mustWork = TRUE)
  if (!isTRUE(.dsvert_identity_test_mode())) {
    .dsvert_reject_ephemeral_or_library_path(
      root, "private session storage root")
  }
  sessions <- file.path(root, "transient-sessions-v1")
  if (!dir.exists(sessions) && !dir.create(sessions, recursive = FALSE,
                                            showWarnings = FALSE, mode = "0700")) {
    stop("Could not create the private session storage directory",
         call. = FALSE)
  }
  if (.dsvert_path_is_link(sessions)) {
    stop("The private session storage directory must not be a symbolic link",
         call. = FALSE)
  }
  Sys.chmod(sessions, mode = "0700")
  if (!.dsvert_private_mode(sessions, directory = TRUE)) {
    stop("The private session storage directory must be owner-only",
         call. = FALSE)
  }
  normalizePath(sessions, winslash = "/", mustWork = TRUE)
}

.dsvert_session_private_directory <- function(path, label) {
  if (.dsvert_path_is_link(path) || !dir.exists(path) ||
      !.dsvert_private_mode(path, directory = TRUE)) {
    stop("The ", label, " must be an owner-only directory, not a symbolic link",
         call. = FALSE)
  }
  invisible(path)
}

.expected_session_dir <- function(ss) {
  sid <- ss$.session_id
  .validate_storage_component(sid, "session storage identifier")
  # Bind administrator configuration once. Other logins may share this R
  # process while retaining independent custodian roots (for example DSLite).
  if (is.null(ss$.session_storage_root)) {
    ss$.session_storage_root <- .dsvert_session_storage_root()
  }
  root <- ss$.session_storage_root
  .dsvert_session_private_directory(root, "private session storage root")
  .dsvert_session_private_directory(dirname(root), "private custodian root")
  file.path(root, paste0("dsvert_", sid))
}

.assert_session_dir <- function(ss) {
  expected <- .expected_session_dir(ss)
  actual <- ss$.session_dir
  if (!is.null(actual) && !identical(
      normalizePath(actual, mustWork = FALSE),
      normalizePath(expected, mustWork = FALSE))) {
    stop("Invalid session storage path", call. = FALSE)
  }
  if (!is.null(actual)) {
    .dsvert_session_private_directory(actual, "private session directory")
  }
  expected
}

# --- Transient Blob Operations ---

# --- Persistent Key Operations ---

# --- Session Cleanup ---

#' Clean up all session storage (memory + disk with secure deletion)
#' @param ss Session environment
#' @keywords internal
.session_dir_cleanup <- function(ss) {
  if (is.environment(ss$.dsvert_dsi_relay)) {
    tryCatch(.dsvert_relay_close(ss), error = function(e) NULL)
  }
  # Clear memory
  ss$blobs <- NULL
  ss$keys <- NULL
  ss$blob_chunks <- NULL
  ss$blob_chunk_receipts <- NULL
  ss$.typed_blob_destinations <- NULL
  ss$.typed_blob_transfers <- NULL
  ss$.typed_blob_receipts <- NULL
  ss$.typed_blob_receipt_latest <- NULL
  ss$.typed_blob_ticket_index <- NULL
  ss$.typed_blob_outbound <- NULL
  ss$.typed_blob_outbound_ticket_index <- NULL
  ss$.typed_blob_outbound_receipts <- NULL
  ss$.typed_blob_outbound_receipt_latest <- NULL
  ss$.typed_blob_pending_operations <- NULL
  ss$.typed_blob_retained_head <- NULL
  ss$.typed_blob_receive_sweep_cursor <- NULL
  ss$.typed_blob_source_sweep_cursor <- NULL
  # Clear disk
  d <- ss$.session_dir
  if (!is.null(d) && dir.exists(d)) {
    .assert_session_dir(ss)
    # Secure-delete key files
    key_dir <- file.path(d, "keys")
    if (dir.exists(key_dir)) {
      for (f in list.files(key_dir, full.names = TRUE)) {
        size <- file.info(f)$size
        if (!is.na(size) && size > 0L) {
          tryCatch(writeBin(raw(min(size, 1048576L)), f),
                   error = function(e) NULL)
        }
      }
    }
    unlink(d, recursive = TRUE)
  }
  ss$.session_dir <- NULL
  if (exists(".dsvert_resource_unregister", mode = "function",
             inherits = TRUE)) {
    .dsvert_resource_unregister(ss)
  }
}
