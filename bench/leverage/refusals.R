# Influence guard, layer one: how often the local leverage check refuses
# genuine models, and that isolating columns are always refused.
#
#   Rscript bench/leverage/refusals.R [output.csv]
#
# Each design is one owner's block of p columns over n admitted people, with
# the intercept, as the server checks it (dsVert:::.model_leverage_top, the
# production computation). k = nfilter.subset = 3, dsBase's default. Designs
# whose binary columns or factor levels hold fewer than nfilter.tab = 3 people
# are redrawn: today's admission already refuses them, so they are not counted.
suppressMessages(library(dsVert))
top <- function(x, k = 3L) dsVert:::.model_leverage_top(cbind(1, x), k)
args <- commandArgs(TRUE)
out <- if (length(args)) args[[1]] else "leverage-refusals.csv"
taus <- c(.5, .75, .9); ns <- c(300L, 1000L, 10000L); ps <- c(5L, 10L, 20L)
reps <- 200L

levels_of <- function(n, prob) {
  repeat {
    f <- factor(sample(seq_along(prob), n, TRUE, prob), levels = seq_along(prob))
    if (all(table(f) >= 3L)) return(f)
  }
}
dummies <- function(f) stats::model.matrix(~ f)[, -1, drop = FALSE]
binary <- function(n, prevalence) {
  repeat {
    v <- rbinom(n, 1, prevalence)
    if (min(sum(v), n - sum(v)) >= 3L) return(v)
  }
}
fill <- function(make, n, p) {
  x <- NULL
  while (is.null(x) || ncol(x) < p) x <- cbind(x, make(n))
  x[, seq_len(p), drop = FALSE]
}

designs <- list(
  # Correlated normal columns (AR(1), 0.3).
  normal = function(n, p) {
    z <- matrix(rnorm(n * p), n)
    for (j in seq_len(p)[-1]) z[, j] <- .3 * z[, j - 1] + sqrt(1 - .09) * z[, j]
    z
  },
  # Moderately skewed measurements: log-normal (sdlog 0.5 and 0.75),
  # gamma(2) and chi-square(4) columns.
  skewed = function(n, p) {
    makers <- list(function(n) rlnorm(n, 0, .5), function(n) rgamma(n, 2), function(n) rlnorm(n, 0, .75),
      function(n) rchisq(n, 4))
    sapply(seq_len(p), function(j) makers[[(j - 1L) %% 4L + 1L]](n))
  },
  # Heavy-tailed costs and doses: log-normal (sdlog 1 and 1.5), gamma(0.5),
  # zero-inflated gamma and exponential columns.
  heavy = function(n, p) {
    makers <- list(function(n) rlnorm(n, 0, 1), function(n) rlnorm(n, 0, 1.5), function(n) rgamma(n, .5),
      function(n) ifelse(runif(n) < .3, 0, rgamma(n, 1)), function(n) rexp(n))
    sapply(seq_len(p), function(j) makers[[(j - 1L) %% 5L + 1L]](n))
  },
  # Normal columns where each value is, with probability 0.002, an extreme
  # value of 5 to 15 standard deviations (spikes, entry errors).
  extreme = function(n, p) {
    z <- matrix(rnorm(n * p), n); hit <- runif(n * p) < .002
    z[hit] <- sample(c(-1, 1), sum(hit), TRUE) * runif(sum(hit), 5, 15)
    z
  },
  # Half main effects (normal and log-normal), half squares and products.
  interactions = function(n, p) {
    m <- ceiling(p / 2)
    main <- sapply(seq_len(m), function(j) if (j %% 3L == 0L) rlnorm(n, 0, .5) else rnorm(n))
    extra <- sapply(seq_len(p - m), function(j) {
      a <- (j - 1L) %% m + 1L; b <- if (j %% 2L == 1L) a else a %% m + 1L
      main[, a] * main[, b]
    })
    cbind(main, extra)[, seq_len(p), drop = FALSE]
  },
  # Factors and binary indicators with realistic and rare levels.
  factors = function(n, p) fill(function(n) cbind(
    dummies(levels_of(n, c(.5, .3, .2))), dummies(levels_of(n, c(.4, .25, .2, .1, .05))),
    binary(n, .1), dummies(levels_of(n, c(.3, .25, .2, .15, .08, .02))), binary(n, .03)), n, p),
  # A cohort: age, sex, BMI, blood pressure, cholesterol, glucose, CRP,
  # smoking, education, income, alcohol, activity, region, diabetes,
  # medications, age squared and age by sex.
  cohort = function(n, p) {
    age <- pmin(90, pmax(18, rnorm(n, 50, 12))); sex <- binary(n, .5)
    x <- cbind(age = age, sex = sex, bmi = rlnorm(n, log(26), .18), sbp = rnorm(n, 130, 18),
      chol = rnorm(n, 5.2, 1), glucose = rlnorm(n, log(5.5), .25), crp = rlnorm(n, log(2), 1),
      dummies(levels_of(n, c(.55, .3, .15))), dummies(levels_of(n, c(.2, .35, .3, .15))),
      income = rlnorm(n, log(3e4), .6), alcohol = ifelse(runif(n) < .4, 0, rgamma(n, 1.5, .15)),
      activity = rgamma(n, 2, .5), dummies(levels_of(n, c(.3, .25, .2, .15, .07, .03))),
      diabetes = binary(n, .08), medications = rpois(n, 1.2), age2 = (age - 50)^2, agesex = age * sex)
    x[, seq_len(p), drop = FALSE]
  })

# Isolating columns added to a cohort design of p - 1 columns: one person,
# two people, one large value with noise elsewhere, and a real column (age)
# plus one person, by one unit or below lm()'s aliasing tolerance.
isolating <- list(
  indicator = function(x, n) { v <- rep(0, n); v[sample(n, 1)] <- 1; v },
  `two people` = function(x, n) { v <- rep(0, n); v[sample(n, 2)] <- 1; v },
  `large value, 10 sqrt(n)` = function(x, n) { v <- rnorm(n); v[sample(n, 1)] <- 10 * sqrt(n); v },
  `large value, 1e6` = function(x, n) { v <- rnorm(n); v[sample(n, 1)] <- 1e6; v },
  `age + 1 at one person` = function(x, n) { v <- x[, 1]; i <- sample(n, 1); v[i] <- v[i] + 1; v },
  `age + 1e-9 at one person` = function(x, n) { v <- x[, 1]; i <- sample(n, 1); v[i] <- v[i] + 1e-9; v })

set.seed(20261231); rows <- list()
for (n in ns) for (p in ps) {
  for (d in names(designs)) {
    s <- vapply(seq_len(reps), function(r) top(designs[[d]](n, p)), numeric(1))
    rows[[length(rows) + 1L]] <- data.frame(kind = "genuine", design = d, n = n, p = p, reps = reps,
      median = stats::median(s), q95 = unname(stats::quantile(s, .95)),
      t(setNames(vapply(taus, function(t) mean(s >= t), numeric(1)), paste0("refused_", taus))))
  }
  for (d in names(isolating)) {
    s <- vapply(seq_len(50L), function(r) { x <- designs$cohort(n, p - 1L); top(cbind(x, isolating[[d]](x, n))) }, numeric(1))
    rows[[length(rows) + 1L]] <- data.frame(kind = "isolating", design = d, n = n, p = p, reps = 50L,
      median = stats::median(s), q95 = unname(stats::quantile(s, .95)),
      t(setNames(vapply(taus, function(t) mean(s >= t), numeric(1)), paste0("refused_", taus))))
  }
  cat("done n =", n, "p =", p, "\n")
}
result <- do.call(rbind, rows)
utils::write.csv(result, out, row.names = FALSE)
cell <- function(r) paste(sprintf("%.0f", 100 * unlist(r[paste0("refused_", taus)])), collapse = "/")
for (kind in c("genuine", "isolating")) {
  sub <- result[result$kind == kind, ]
  table <- do.call(rbind, lapply(split(sub, sub$design), function(g) {
    v <- vapply(seq_len(nrow(g)), function(i) cell(g[i, ]), character(1))
    setNames(v, paste0("n=", g$n, ",p=", g$p))
  }))
  cat("\n", kind, ": percent refused at tau =", paste(taus, collapse = "/"), "\n")
  print(noquote(table))
}
