# Public discovery never loads private bytes into the R session.
vertKeyDS <- function() {
  value <- .callMpcTool("service-key", list(root = .dsvert_state_root()))
  list(key = value$key, replaced = value$replaced,
       storage = "The key lives in the service's private folder. Keep its volume when replacing the container; this session cannot verify whether the volume has a persistent name.")
}
