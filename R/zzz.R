.dsvert_state_root <- function(
    environment = Sys.getenv("DSVERT_STATE_DIR", unset = ""),
    rock_home = Sys.getenv("ROCK_HOME", unset = ""),
    home = Sys.getenv("HOME", unset = "")) {
  value <- if (nzchar(environment)) {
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

.onLoad <- function(libname, pkgname) {
  description_path <- system.file("DESCRIPTION", package = pkgname, lib.loc = libname)
  if (!nzchar(description_path)) stop("Cannot locate the remote-method registry", call. = FALSE)
  .dsvert_guard_remote_entrypoints(asNamespace(pkgname), description_path)
}
