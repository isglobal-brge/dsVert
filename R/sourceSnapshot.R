.dsvert_snapshot_columns <- function(data) {
  if (!is.data.frame(data) || anyDuplicated(names(data)) ||
      any(!nzchar(names(data)))) {
    stop("The protected snapshot must be a data frame with unique columns",
         call. = FALSE)
  }
  columns <- sort(names(data), method = "radix")
  strip_opal_metadata <- function(column) {
    metadata <- c(
      "opal.value_type", "opal.entity_type", "opal.unit",
      "opal.referenced_entity_type", "opal.mime_type", "opal.repeatable",
      "opal.occurrence_group", "opal.index", "opal.nature")
    required <- c(
      "opal.value_type", "opal.entity_type", "opal.repeatable",
      "opal.index", "opal.nature")
    attribute_names <- names(attributes(column))
    if (is.null(attribute_names)) return(column)
    if (anyNA(attribute_names) || any(!nzchar(attribute_names)) ||
        anyDuplicated(attribute_names)) {
      stop("Protected snapshot columns contain invalid or executable attributes",
           call. = FALSE)
    }
    opal_names <- attribute_names[startsWith(attribute_names, "opal.")]
    if (!length(opal_names)) return(column)
    if (any(!opal_names %in% metadata)) {
      stop("Protected snapshot columns contain invalid Opal metadata",
           call. = FALSE)
    }
    if (!all(required %in% opal_names)) {
      stop("Protected snapshot columns contain incomplete Opal metadata",
           call. = FALSE)
    }

    plain_scalar <- function(value, type) {
      identical(typeof(value), type) && is.null(attributes(value)) &&
        length(value) == 1L && !is.na(value)
    }
    bounded_text <- function(value) {
      plain_scalar(value, "character") && nzchar(value) &&
        nchar(value, type = "bytes") <= 1024L
    }
    value_type <- attr(column, "opal.value_type", exact = TRUE)
    entity_type <- attr(column, "opal.entity_type", exact = TRUE)
    repeatable <- attr(column, "opal.repeatable", exact = TRUE)
    index <- attr(column, "opal.index", exact = TRUE)
    nature <- attr(column, "opal.nature", exact = TRUE)
    valid <- plain_scalar(value_type, "character") && value_type %in% c(
      "binary", "boolean", "date", "datetime", "decimal", "integer",
      "linestring", "locale", "point", "polygon", "text") &&
      bounded_text(entity_type) &&
      plain_scalar(repeatable, "double") && repeatable %in% c(0, 1) &&
      plain_scalar(index, "double") && is.finite(index) &&
      index >= 0 && index <= .Machine$integer.max && index == floor(index) &&
      plain_scalar(nature, "character") && nature %in% c(
        "CATEGORICAL", "CONTINUOUS", "TEMPORAL", "BINARY", "UNDETERMINED")
    optional <- intersect(setdiff(metadata, required), opal_names)
    valid <- isTRUE(valid) && all(vapply(optional, function(name) {
      bounded_text(attr(column, name, exact = TRUE))
    }, logical(1L)))
    if (!valid) {
      stop("Protected snapshot columns contain invalid Opal metadata",
           call. = FALSE)
    }
    for (name in opal_names) attr(column, name) <- NULL
    column
  }
  # Bypass data-frame subclass methods: the committed columns must be the
  # same columns later consumed by the mechanisms.
  values <- stats::setNames(lapply(columns, function(column) {
    strip_opal_metadata(.subset2(data, column))
  }), columns)
  unsupported <- vapply(values, function(column) {
    (is.list(column) && !is.data.frame(column)) ||
      !is.atomic(column) || !is.null(dim(column)) ||
      length(column) != nrow(data)
  }, logical(1L))
  if (any(unsupported)) {
    stop("List, matrix, and array columns are not supported in a protected snapshot",
         call. = FALSE)
  }

  supported_object <- vapply(values, function(column) {
    declared_class <- attr(column, "class", exact = TRUE)
    is.null(declared_class) ||
      identical(declared_class, "factor") ||
      identical(declared_class, c("ordered", "factor")) ||
      identical(declared_class, "Date") ||
      identical(declared_class, c("POSIXct", "POSIXt")) ||
      identical(declared_class, "difftime")
  }, logical(1L))
  if (any(!supported_object)) {
    stop("Protected snapshot columns must use base atomic vectors, factor/ordered, Date, POSIXct, or difftime; custom S3 classes must be converted explicitly",
         call. = FALSE)
  }

  valid_attributes <- vapply(values, function(column) {
    declared_class <- attr(column, "class", exact = TRUE)
    allowed <- if (is.null(declared_class)) {
      "names"
    } else if (identical(declared_class, "factor") ||
               identical(declared_class, c("ordered", "factor"))) {
      c("names", "levels", "class")
    } else if (identical(declared_class, c("POSIXct", "POSIXt"))) {
      c("names", "class", "tzone")
    } else if (identical(declared_class, "difftime")) {
      c("names", "class", "units")
    } else {
      c("names", "class")
    }
    attribute_names <- names(attributes(column))
    if (is.null(attribute_names)) attribute_names <- character()
    if (any(!attribute_names %in% allowed)) return(FALSE)
    if (!is.null(names(column)) &&
        (!is.character(names(column)) ||
         length(names(column)) != length(column))) return(FALSE)
    if (identical(declared_class, "factor") ||
        identical(declared_class, c("ordered", "factor"))) {
      levels <- attr(column, "levels", exact = TRUE)
      codes <- column
      attributes(codes) <- NULL
      if (typeof(codes) != "integer" || !is.character(levels) ||
          anyNA(levels) || anyDuplicated(levels) ||
          any(!is.na(codes) & (codes < 1L | codes > length(levels)))) {
        return(FALSE)
      }
    }
    if (identical(declared_class, "Date") &&
        !typeof(column) %in% c("integer", "double")) return(FALSE)
    if (identical(declared_class, c("POSIXct", "POSIXt"))) {
      timezone <- attr(column, "tzone", exact = TRUE)
      if (!typeof(column) %in% c("integer", "double") ||
          (!is.null(timezone) &&
           (!is.character(timezone) || !length(timezone) ||
            length(timezone) > 3L || anyNA(timezone)))) return(FALSE)
    }
    if (identical(declared_class, "difftime")) {
      units <- attr(column, "units", exact = TRUE)
      if (!typeof(column) %in% c("integer", "double") ||
          !is.character(units) || length(units) != 1L || is.na(units) ||
          !units %in% c("secs", "mins", "hours", "days", "weeks")) {
        return(FALSE)
      }
    }
    TRUE
  }, logical(1L))
  if (any(!valid_attributes)) {
    stop("Protected snapshot columns contain invalid or executable attributes",
         call. = FALSE)
  }
  values
}

.dsvert_snapshot_digest <- function(data) {
  row_count <- nrow(data)
  data <- .dsvert_snapshot_columns(data)
  columns <- names(data)
  schema <- lapply(data, function(column) list(
    storage_type = typeof(column),
    class = class(column),
    levels = if (is.factor(column)) levels(column) else NULL,
    timezone = attr(column, "tzone", exact = TRUE)))
  starts <- if (row_count) {
    seq.int(1L, row_count, by = 65536L)
  } else {
    integer()
  }
  # Hash whole column blocks instead of invoking the serializer once per row.
  # Column order is canonical, block order is retained, and every column uses
  # the same public row boundaries; consequently both patient order and the
  # cross-column row association are committed.  Peak temporary memory is one
  # serialized block rather than the complete data frame.
  column_blocks <- lapply(data, function(column) {
    hashes <- if (!length(starts)) {
      character()
    } else {
      vapply(starts, function(start) {
        end <- min(row_count, start + 65536L - 1L)
        digest::digest(
          unname(.subset(column, start:end)),
          algo = "sha256", serialize = TRUE,
          serializeVersion = 3L)
      }, character(1L))
    }
    list(length = length(column), blocks = unname(hashes))
  })
  digest::digest(
    list(
      protocol = paste0(
        "dsvert-ordered-column-block-snapshot-v",
        "dsvert-source-snapshot-v2"),
      row_count = row_count,
      chunk_rows = 65536L,
      columns = columns,
      schema = schema,
      column_blocks = column_blocks),
    algo = "sha256", serialize = TRUE, serializeVersion = 3L)
}


.dsvert_canonical_label_values <- function(
    value, name = "label values", allow_na = TRUE,
    allow_blank = TRUE) {
  if (!is.atomic(value) || !is.null(dim(value))) {
    stop(name, " must use one supported atomic representation",
         call. = FALSE)
  }
  declared_class <- attr(value, "class", exact = TRUE)
  factor_value <- identical(declared_class, "factor") ||
    identical(declared_class, c("ordered", "factor"))
  plain_value <- is.null(declared_class)
  result <- if (factor_value) {
    levels <- attr(value, "levels", exact = TRUE)
    codes <- value
    attributes(codes) <- NULL
    if (typeof(codes) != "integer" || !is.character(levels) ||
        anyNA(levels) || anyDuplicated(levels) ||
        any(!is.na(codes) & (codes < 1L | codes > length(levels)))) {
      stop(name, " contains an invalid factor representation",
           call. = FALSE)
    }
    unname(levels[codes])
  } else if (plain_value && is.character(value)) {
    unname(value)
  } else if (plain_value && is.logical(value)) {
    ifelse(is.na(value), NA_character_,
           ifelse(value, "TRUE", "FALSE"))
  } else if (plain_value && typeof(value) == "integer") {
    result <- rep(NA_character_, length(value))
    present <- !is.na(value)
    result[present] <- sprintf("%d", value[present])
    result
  } else if (plain_value && typeof(value) == "double") {
    present <- !is.na(value)
    if (any(!is.finite(value[present])) ||
        any(value[present] != floor(value[present])) ||
        any(abs(value[present]) > 2^53 - 1)) {
      stop(name, " numeric values must be finite exactly representable integers",
           call. = FALSE)
    }
    result <- rep(NA_character_, length(value))
    # Explicit formatting is independent of digits/scipen/OutDec and maps
    # negative zero to the same identifier as zero.
    normalized <- value[present]
    normalized[normalized == 0] <- 0
    result[present] <- sprintf("%.0f", normalized)
    result
  } else {
    stop(name, " must use character, factor, logical, integer, or exact integer-valued double data",
         call. = FALSE)
  }
  result <- enc2utf8(result)
  if (!isTRUE(allow_na) && anyNA(result)) {
    stop(name, " must not contain missing values", call. = FALSE)
  }
  if (!isTRUE(allow_blank) && any(!is.na(result) & !nzchar(trimws(result)))) {
    stop(name, " must not contain blank values", call. = FALSE)
  }
  result
}
