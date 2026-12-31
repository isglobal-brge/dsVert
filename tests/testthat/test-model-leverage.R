leverage_top <- function(x, k = 3L, weights = rep(1, nrow(x))) {
  h <- stats::hat(sqrt(weights) * x, intercept = FALSE)
  sum(utils::head(sort(h, decreasing = TRUE), k - 1L))
}

test_that("the local rule sums the k - 1 largest leverages of the block with its intercept", {
  set.seed(7101); n <- 300L
  x <- cbind(1, matrix(rnorm(n * 5), n), rlnorm(n), rexp(n)^2)
  w <- runif(n, .2, 3)
  for (k in c(2L, 3L, 5L)) {
    expect_equal(.model_leverage_top(x, k), leverage_top(x, k), tolerance = 1e-10)
    expect_equal(.model_leverage_top(x, k, w), leverage_top(x, k, w), tolerance = 1e-10)
    # Blocks of rows, and columns as a list, give the same sums as one block.
    expect_equal(.model_leverage_top(x, k, w, block = 7L), .model_leverage_top(x, k, w), tolerance = 1e-12)
    expect_equal(.model_leverage_top(lapply(seq_len(ncol(x)), function(j) x[, j]), k, w, block = 7L),
      .model_leverage_top(x, k, w), tolerance = 1e-12)
  }
  expect_identical(.model_leverage_top(x, 1L), 0)
})

test_that("isolating columns reach tau and exact level relations do not", {
  set.seed(7102); n <- 1000L; x <- rnorm(n); one <- rep(0, n); one[17] <- 1
  base <- cbind(1, x, rnorm(n))
  expect_gt(.model_leverage_top(cbind(base, one), 3L), .99)
  spike <- rnorm(n); spike[17] <- 1e4
  expect_gt(.model_leverage_top(cbind(base, spike), 3L), .99)
  expect_gt(.model_leverage_top(cbind(base, x + one), 3L), .99)
  # Below lm()'s aliasing tolerance the difference still sits on one person.
  expect_identical(.model_leverage_top(cbind(base, x + 1e-9 * one), 3L), Inf)
  expect_lt(.model_leverage_top(base, 3L), .1)
  # All level indicators of a factor, alone and in a slope, with the intercept.
  f <- factor(sample(letters[1:4], n, TRUE)); levels <- stats::model.matrix(~ f - 1)
  top <- .model_leverage_top(cbind(base, levels, x * levels), 3L)
  expect_true(is.finite(top))
  expect_equal(top, leverage_top(cbind(base, levels[, -1], x * levels[, -1])), tolerance = 1e-10)
  # A level of m people gives each of them at least 1/m: levels of 3 and 4
  # people, which nfilter.tab admits, stay below tau.
  for (m in 3:4) {
    small <- as.numeric(seq_len(n) <= m)
    top <- .model_leverage_top(cbind(base, small), 3L)
    expect_gte(top, 2 / m); expect_lt(top, .dsvert_leverage_tau)
  }
  expect_gt(.dsvert_leverage_tau, 2 / 3)
})

test_that("aliased columns pass only when their relation holds at every row", {
  set.seed(7108); n <- 400L; x <- rnorm(n); t <- rbinom(n, 1, .4); k <- rpois(n, 3); m <- rpois(n, 2)
  base <- cbind(1, x, t, t * x)
  plain <- leverage_top(base)
  # Real coefficients within rounding: a fitted value as a factor, a scaled copy.
  fitted <- .3 + .7 * t + .2 * x
  expect_equal(.model_leverage_top(cbind(base, fitted * t * x, x / 3), 3L), leverage_top(cbind(base, x^2 * t)), tolerance = 1e-9)
  # Exact few-bit relations: sums of counts, power-of-two scalings.
  expect_true(is.finite(.model_leverage_top(cbind(1, k, m, k + m, 2^-40 * x, x), 3L)))
  # A few-bit relation that fails at some rows only is refused, whatever the difference.
  for (delta in c(2^-50, 1e-9)) {
    half <- x / 2; half[7] <- half[7] + delta
    expect_identical(.model_leverage_top(cbind(base, half), 3L), Inf)
  }
  one <- x; one[1:(n / 2)] <- one[1:(n / 2)] + 2^-50
  two <- x; two[2:(n / 2 + 1)] <- two[2:(n / 2 + 1)] + 2^-50
  expect_identical(.model_leverage_top(cbind(base, one, two), 3L), Inf)
  # A real relation with a difference above its rounding at one person is refused.
  third <- x / 3; third[7] <- third[7] + 1e-12
  expect_identical(.model_leverage_top(cbind(base, third), 3L), Inf)
  # Exact relations with many-bit coefficients (integer data, exact centring)
  # pass; two units in the last place at one person do not.
  c40 <- round(.1234567890123 * 2^40) / 2^40; many <- c40 * k
  expect_true(is.finite(.model_leverage_top(cbind(1, k, many), 3L)))
  many[9] <- many[9] + 2 * .Machine$double.eps * abs(many[9])
  expect_identical(.model_leverage_top(cbind(1, k, many), 3L), Inf)
  levels <- stats::model.matrix(~ factor(sample(1:4, n, TRUE)) - 1)
  centred <- apply(levels, 2, function(v) (v - round(mean(v) * 2^30) / 2^30) / 2^ceiling(log2(stats::sd(v))))
  expect_true(is.finite(.model_leverage_top(cbind(1, centred, x), 3L)))
  expect_equal(plain, .model_leverage_top(base, 3L), tolerance = 1e-10)
})

leverage_plan <- function(sites, columns, formula, parameters, weight = NULL) {
  plan <- list(session = "", alignment = "alignment-test", n = 60L,
    keys = as.list(setNames(paste0("key-", sites), sites)), columns = columns,
    parameters = parameters, formula = formula, mode = "gram", family = "gaussian")
  if (!is.null(weight)) plan$weight <- weight
  plan
}

leverage_column <- function(name, site, id, code = 1L, column = 1L)
  list(name = name, site = site, factors = list(list(id = id, site = site, code = code, column = column)))

test_that("the plan is refused before any protected work for two and three owners", {
  set.seed(7103); n <- 60L
  D <- data.frame(y = rnorm(n), x = rnorm(n), z = rnorm(n), w = runif(n, .5, 2))
  engine <- character(); real <- dsVert:::.callMpcTool
  testthat::local_mocked_bindings(.callMpcTool = function(command, input, ...) {
    engine <<- c(engine, command)
    if (command == "service-key") return(list(key = "key-A"))
    real(command, input, ...)
  }, .package = "dsVert")
  expressions <- list(list(id = "e1", text = "y", role = "response"), list(id = "e2", text = "x", role = "predictor"),
    list(id = "e3", text = "z", role = "predictor"), list(id = "e4", text = "w", role = "weight"))
  for (sites in list(c("A", "B"), c("A", "B", "C"))) for (weighted in c(FALSE, TRUE)) {
    cols <- list(leverage_column("y", "B", "b1"), leverage_column("x", "A", "e2"), leverage_column("z", "A", "e3"))
    weight <- if (weighted) list(id = "e4", site = "A", code = 1L, column = 1L)
    for (isolated in c(FALSE, TRUE)) {
      storage <- new.env(parent = emptyenv()); storage$.models <- new.env(parent = emptyenv())
      D$z[9] <- if (isolated) 400 else D$z[10]
      local({
        attr(D, "dsvert.alignment") <- list(id = "alignment-test")
        testthat::local_mocked_bindings(.session_storage = function() storage, .package = "dsVert")
        vertModelDS("D", "leverage-test", "prepare", .model_encode(list(family = "gaussian",
          expressions = if (weighted) expressions[-1] else expressions[2:3])))
        plan <- leverage_plan(sites, cols, "y~x+z", 3L, weight)
        if (isolated) {
          expect_error(vertModelDS("D", "leverage-test", "plan", .model_encode(plan)),
            "Joint model refused: nfilter.subset leverage")
          state <- storage$.models[["leverage-test"]]
          expect_false(isTRUE(state$planned)); expect_length(state$done, 0L)
        } else expect_identical(vertModelDS("D", "leverage-test", "plan", .model_encode(plan))$ready, TRUE)
      })
    }
  }
  # No protected work starts: the engine only names this server.
  expect_false(any(c("cross", "chain") %in% engine))
})

test_that("a level of three people passes the plan and the refusal suggests a transform", {
  set.seed(7109); n <- 60L
  D <- data.frame(x = rnorm(n), rare = rep(c(1, 0), c(3, n - 3)), spike = rnorm(n)); D$spike[5] <- 300
  attr(D, "dsvert.alignment") <- list(id = "alignment-test")
  real <- dsVert:::.callMpcTool
  testthat::local_mocked_bindings(
    .callMpcTool = function(command, input, ...) if (command == "service-key") list(key = "key-A") else real(command, input, ...),
    .package = "dsVert")
  for (rare in c(TRUE, FALSE)) {
    storage <- new.env(parent = emptyenv()); storage$.models <- new.env(parent = emptyenv())
    local({
      testthat::local_mocked_bindings(.session_storage = function() storage, .package = "dsVert")
      third <- if (rare) "rare" else "spike"
      vertModelDS("D", "leverage-test", "prepare", .model_encode(list(family = "gaussian",
        expressions = list(list(id = "e2", text = "x", role = "predictor"), list(id = "e3", text = third, role = "predictor")))))
      plan <- leverage_plan(c("A", "B"), list(leverage_column("y", "B", "b1"), leverage_column("x", "A", "e2"),
        leverage_column(third, "A", "e3")), paste("y~x+", third), 3L)
      if (rare) expect_identical(vertModelDS("D", "leverage-test", "plan", .model_encode(plan))$ready, TRUE)
      else expect_error(vertModelDS("D", "leverage-test", "plan", .model_encode(plan)),
        "a heavy-tailed or extreme column can cause this; consider a log or another transform", fixed = TRUE)
    })
  }
})

test_that("an isolating weight at its owner is refused", {
  set.seed(7104); n <- 60L
  D <- data.frame(x = rnorm(n), w = runif(n, .5, 2)); D$w[3] <- 1e5
  attr(D, "dsvert.alignment") <- list(id = "alignment-test")
  storage <- new.env(parent = emptyenv()); storage$.models <- new.env(parent = emptyenv())
  real <- dsVert:::.callMpcTool
  testthat::local_mocked_bindings(.session_storage = function() storage,
    .callMpcTool = function(command, input, ...) if (command == "service-key") list(key = "key-A") else real(command, input, ...),
    .package = "dsVert")
  vertModelDS("D", "leverage-test", "prepare", .model_encode(list(family = "gaussian",
    expressions = list(list(id = "e2", text = "x", role = "predictor"), list(id = "e4", text = "w", role = "weight")))))
  plan <- leverage_plan(c("A", "B"), list(leverage_column("y", "B", "b1"), leverage_column("x", "A", "e2")), "y~x", 2L,
    list(id = "e4", site = "A", code = 1L, column = 1L))
  expect_error(vertModelDS("D", "leverage-test", "plan", .model_encode(plan)), "nfilter.subset leverage")
})

leverage_state <- function(values, metadata = list(), mask = NULL, site = "A", groups = character()) {
  state <- new.env(parent = emptyenv()); state$site <- site; state$n <- NROW(values[[1]])
  state$expressions <- lapply(values, function(v) { v <- as.matrix(v); list(one = v, two = v) })
  state$metadata <- metadata; state$mask <- mask; state$group_ids <- groups
  state
}

test_that("random-effect groups leave the block and their slopes enter as plain columns", {
  set.seed(7105); n <- 90L; g <- rep(1:15, each = 6); x <- rnorm(n); z <- rnorm(n)
  groups <- outer(g, 1:15, "==") * 1
  state <- leverage_state(list(g = groups, x = x, z = z), groups = "g")
  slope <- function(id, j) list(name = paste0("g", j, ":", id), site = "A",
    factors = list(list(id = "g", site = "A", code = 1L, column = j), list(id = id, site = "A", code = 1L, column = 1L)))
  columns <- c(lapply(1:15, function(j) leverage_column(paste0("g", j), "A", "g", column = j)), lapply(1:15, slope, id = "x"))
  block <- .model_leverage_block(state, columns, seq_len(n))
  expect_equal(unname(do.call(cbind, block)), unname(cbind(1, x)))
  z[4] <- 1e4; state$expressions$z <- list(one = as.matrix(z), two = as.matrix(z))
  block <- .model_leverage_block(state, c(columns, lapply(1:15, slope, id = "z")), seq_len(n))
  expect_gt(.model_leverage_top(block, 3L), .99)
})

test_that("absent levels, contrasts and cross-owner interactions use this owner's own parts", {
  set.seed(7106); n <- 120L; f <- factor(sample(c("a", "b", "c"), n, TRUE)); x <- rnorm(n)
  levels <- stats::model.matrix(~ f - 1); contrasts <- stats::contr.sum(3)[as.integer(f), ]
  mask <- rep(TRUE, n); mask[1:3] <- FALSE
  # Two rows whose level is absent from the joint cohort have no level left.
  absent <- 4:5; levels[absent, ] <- 0; contrasts[absent, ] <- 0
  state <- leverage_state(list(x = x), list(f = list(factor = TRUE)), mask)
  state$expressions$f <- list(one = contrasts, two = levels)
  rows <- .model_leverage_rows(state)
  expect_identical(rows, setdiff(seq_len(n), c(1:3, absent)))
  # Sum contrasts, plus a cross-owner interaction whose local part repeats x:
  # the block is the intercept, every level but the first, and x.
  columns <- list(leverage_column("f1", "A", "f", 1L, 1L), leverage_column("f2", "A", "f", 1L, 2L),
    leverage_column("x", "A", "x"),
    list(name = "x:b", site = "joint", factors = list(list(id = "x", site = "A", code = 1L, column = 1L),
      list(id = "b", site = "B", code = 1L, column = 1L))))
  block <- .model_leverage_block(state, columns, rows)
  expect_equal(unname(do.call(cbind, block)), unname(cbind(1, levels[rows, -1], x[rows])))
  top <- .model_leverage_top(block, 3L)
  expect_equal(top, leverage_top(cbind(1, levels[rows, -1], x[rows])), tolerance = 1e-10)
  # An isolating local part of a cross-owner interaction is refused.
  spike <- x; spike[60] <- 1e5; state$expressions$x <- list(one = as.matrix(spike), two = as.matrix(spike))
  expect_gt(.model_leverage_top(.model_leverage_block(state, columns[4], rows), 3L), .99)
})

test_that("group expressions are recognised by their top-level call", {
  expressions <- list(list(id = "e1", text = "y"), list(id = "e2", text = "groups(site)"),
    list(id = "e3", text = "basis(groups(site), 2)"), list(id = "e4", text = "x"))
  expect_identical(.model_group_ids(expressions), "e2")
})

test_that("the block spans the owner's own terms under any coding without aliasing", {
  set.seed(7107); n <- 240L
  data <- data.frame(x = rnorm(n), f = factor(sample(c("a", "b", "c"), n, TRUE)), g = factor(sample(c("u", "v"), n, TRUE)))
  attr(data$g, "contrasts") <- stats::contr.sum(2)
  state <- new.env(parent = emptyenv()); state$site <- "A"; state$n <- n
  state$expressions <- list(); state$metadata <- list()
  for (id in names(data)) {
    b <- .model_basis(data[[id]]); state$metadata[[id]] <- b$metadata; b$metadata <- NULL; state$expressions[[id]] <- b
  }
  # The client's expansion of a formula into columns, for one owner.
  expand <- function(formula) {
    t <- stats::terms(formula); f <- attr(t, "factors"); vars <- rownames(f)
    if (attr(t, "intercept") == 0L) for (j in seq_len(ncol(f))) {
      hit <- which(f[, j] != 0 & vapply(vars, function(v) is.factor(data[[v]]), logical(1)))
      if (length(hit)) { f[hit[1], j] <- 2L; break }
    }
    columns <- list()
    for (j in seq_len(ncol(f))) {
      rows <- which(f[, j] != 0)
      choices <- lapply(rows, function(i) { v <- data[[vars[i]]]
        if (is.factor(v)) seq_len(nlevels(v) - (f[i, j] == 1L)) else 1L })
      grid <- expand.grid(choices)
      for (k in seq_len(nrow(grid))) columns[[length(columns) + 1L]] <- list(site = "A",
        factors = lapply(seq_along(rows), function(a) list(id = vars[rows[a]], site = "A",
          code = as.integer(f[rows[a], j]), column = grid[k, a])))
    }
    columns
  }
  for (formula in list(~ x * f * g, ~ 0 + f + x:f, ~ f:g, ~ x:g + f)) {
    block <- .model_leverage_block(state, expand(formula), seq_len(n))
    expect_identical(qr(do.call(cbind, block))$rank, length(block))
    design <- cbind(1, stats::model.matrix(formula, data))
    expect_equal(.model_leverage_top(block, 3L), leverage_top(design), tolerance = 1e-9)
  }
})
