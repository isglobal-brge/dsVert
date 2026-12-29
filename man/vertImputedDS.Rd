\name{vertImputedDS}
\alias{vertImputedDS}
\title{Create a locally imputed aligned table}
\usage{vertImputedDS(data, value)}
\arguments{\item{data}{Aligned source table name.}\item{value}{Encoded imputation specification from the client.}}
\description{Assign-only operation. Draws remain at their original owner and preserve the aligned row order. Observed and missing counts and local predictor models pass disclosure checks. The non-permissive privacy control level refuses this data-creation operation.}
\value{An aligned data frame for server-side assignment, never an aggregate response.}
