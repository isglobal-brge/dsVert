\name{vertModelDS}
\alias{vertModelDS}
\title{Protected complete-cohort model producer}
\usage{vertModelDS(data, model, action, value = "", number = 0L)}
\arguments{
\item{data}{An aligned table name.}
\item{model}{A fresh model identifier.}
\item{action}{A protocol phase selected by dsVertClient.}
\item{value}{An encoded plan or authenticated relay block.}
\item{number}{A transfer block or key-lane number.}
}
\description{Derives local design columns, checks disclosure rules and passes
authenticated cross sums through the native worker. Only public metadata,
encrypted relay blocks and authorized aggregate contributions are returned.
This is the draft-3 step-17 complete-aligned-cohort stage.}
\value{A phase-specific aggregate reply.}
\keyword{internal}
