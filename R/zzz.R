.dsvert_state_root <- function(
    configured = getOption(
      "dsvert.state_dir", getOption("default.dsvert.state_dir")),
    environment = Sys.getenv("DSVERT_STATE_DIR", unset = ""),
    rock_home = Sys.getenv("ROCK_HOME", unset = ""),
    home = Sys.getenv("HOME", unset = "")) {
  value <- if (!is.null(configured)) {
    configured
  } else if (nzchar(environment)) {
    environment
  } else if (nzchar(rock_home)) {
    file.path(rock_home, ".dsvert")
  } else {
    file.path(home, ".dsvert")
  }
  if (!is.character(value) || length(value) != 1L || is.na(value) ||
      !nzchar(value)) {
    stop("The persistent dsVert state directory is unavailable",
         call. = FALSE)
  }
  value <- path.expand(value)
  if (!grepl("^/", value)) {
    stop("The persistent dsVert state directory must be absolute",
         call. = FALSE)
  }
  value
}

.dsvert_identity_seed_path <- function(
    configured = getOption(
      "dsvert.identity_seed_path",
      getOption("default.dsvert.identity_seed_path"))) {
  if (!is.null(configured)) {
    if (!is.character(configured) || length(configured) != 1L ||
        is.na(configured) || !nzchar(configured)) {
      stop("dsvert.identity_seed_path must be one non-empty path",
           call. = FALSE)
    }
    return(path.expand(configured))
  }
  file.path(.dsvert_state_root(), "identity.seed")
}

.dsvert_configured_identity_seed <- function() {
  # Test-only peer emulation. Production bootstrap rejects a literal seed so
  # package images and shared service profiles cannot clone one deployment
  # identity across nodes.
  seed <- getOption("dsvert.identity_seed")
  if (is.null(seed)) seed <- getOption("default.dsvert.identity_seed")
  # DataSHIELD package profiles commonly materialise an empty-string default.
  # It means "not configured"; it must not shadow the persistent seed.
  if (is.null(seed) ||
      (is.character(seed) && length(seed) == 1L && !is.na(seed) &&
       !nzchar(seed))) {
    return(NULL)
  }
  .dsvert_normalize_crypto_b64(seed, 32L, "dsvert.identity_seed")
}

.dsvert_identity_seed_configuration <- function(allow_test = FALSE) {
  configured <- .dsvert_configured_identity_seed()
  if (!isTRUE(allow_test) && !is.null(configured)) {
    stop(
      "A production identity seed must not be configured in a package image or service profile; restore the owner-only identity.seed file instead",
      call. = FALSE)
  }
  configured
}

.dsvert_identity_seed_matches_configuration <- function(seed) {
  configured <- .dsvert_configured_identity_seed()
  if (!is.null(configured) && !identical(seed, configured)) {
    stop(
      "The configured identity seed conflicts with the persistent identity",
      call. = FALSE)
  }
  invisible(TRUE)
}

.dsvert_secure_random_bytes <- function(n) {
  if (!is.numeric(n) || length(n) != 1L || is.na(n) || !is.finite(n) ||
      n < 1 || n != as.integer(n)) {
    stop("n must be one positive integer", call. = FALSE)
  }
  bytes <- tryCatch(
    openssl::rand_bytes(as.integer(n)),
    error = function(e) {
      stop("Secure operating-system entropy is unavailable: ",
           conditionMessage(e), call. = FALSE)
    }
  )
  if (!is.raw(bytes) || length(bytes) != as.integer(n)) {
    stop("Secure operating-system entropy returned an invalid result",
         call. = FALSE)
  }
  bytes
}

.dsvert_validate_identity_seed_file <- function(seed_path) {
  if (!file.exists(seed_path) || !file_test("-f", seed_path)) {
    stop("Identity seed is not a regular file", call. = FALSE)
  }
  if (.dsvert_path_is_link(seed_path)) {
    stop("Identity seed must not be a symbolic link", call. = FALSE)
  }
  if (!.dsvert_private_mode(seed_path, directory = FALSE) ||
      !identical(.dsvert_link_count(seed_path), 1)) {
    stop("Identity seed must be an owner-only file without hard links",
         call. = FALSE)
  }
  info <- file.info(seed_path)
  if (nrow(info) != 1L || is.na(info$size) ||
      !info$size %in% c(44, 45, 46)) {
    stop("Identity seed file must contain exactly 256 base64-encoded bits",
         call. = FALSE)
  }
  before <- unname(info[c("size", "mtime", "ctime")])
  encoded_raw <- readBin(seed_path, what = "raw", n = info$size + 1L)
  after_info <- file.info(seed_path)
  after <- unname(after_info[c("size", "mtime", "ctime")])
  if (.dsvert_path_is_link(seed_path) ||
      !file.exists(seed_path) || !file_test("-f", seed_path) ||
      !.dsvert_private_mode(seed_path, directory = FALSE) ||
      !identical(.dsvert_link_count(seed_path), 1) ||
      !identical(before, after) || length(encoded_raw) != info$size) {
    stop("Identity seed changed while it was being read", call. = FALSE)
  }
  encoded_text <- rawToChar(encoded_raw)
  encoded <- if (info$size == 44) {
    encoded_text
  } else if (info$size == 45 && endsWith(encoded_text, "\n")) {
    substr(encoded_text, 1L, 44L)
  } else if (info$size == 46 && endsWith(encoded_text, "\r\n")) {
    substr(encoded_text, 1L, 44L)
  } else {
    ""
  }
  canonical <- tryCatch(
    .dsvert_normalize_crypto_b64(
      encoded, 32L, "identity seed"),
    error = function(e) NULL)
  if (is.null(canonical) ||
      !identical(encoded, canonical)) {
    stop("Identity seed file must contain exactly 256 base64-encoded bits",
         call. = FALSE)
  }
  canonical
}

# Loading and installation never generate persistent signing material.
# Administrators provision an owner-only Ed25519 key before serving requests.
.dsvert_initialize_service_state <- function() {
  .dsvert_remove_retired_state()
  invisible(.get_identity_seed())
}

.onLoad <- function(libname, pkgname) {
  .dsvert_remove_retired_state()
  description_path <- system.file("DESCRIPTION", package = pkgname, lib.loc = libname)
  if (!nzchar(description_path)) stop("Cannot locate the remote-method registry", call. = FALSE)
  .dsvert_guard_remote_entrypoints(asNamespace(pkgname), description_path)
}
