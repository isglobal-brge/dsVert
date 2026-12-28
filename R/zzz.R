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

.dsvert_initialize_service_state <- function() invisible(NULL)

.onLoad <- function(libname, pkgname) {
  .dsvert_remove_retired_state()
  description_path <- system.file("DESCRIPTION", package = pkgname, lib.loc = libname)
  if (!nzchar(description_path)) stop("Cannot locate the remote-method registry", call. = FALSE)
  .dsvert_guard_remote_entrypoints(asNamespace(pkgname), description_path)
}
