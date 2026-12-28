\name{vert-alignment}
\alias{vertKeyDS}
\alias{vertTrustedDS}
\alias{vertHelloDS}
\alias{vertBindDS}
\alias{vertConfirmDS}
\alias{vertCloseDS}
\alias{vertAlignDS}
\alias{vertAlignedDS}
\alias{vertStatusDS}
\title{Service endpoints for authenticated people matching}
\description{Internal DataSHIELD endpoints used by dsVertClient's ds.vert.key,
ds.vert.trusted, ds.vert.align and ds.vert.is_aligned. They return only public
metadata, ciphertext, or a server-side assigned table. Persistent private keys
are read and used inside the native worker. Use the client functions.}
\keyword{internal}
