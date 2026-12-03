# dnstxtjwt

> [!IMPORTANT]
> **This repository has moved and is archived.** Development continues at
> [https://github.com/rdkcentral/dnstxtjwt](https://github.com/rdkcentral/dnstxtjwt).
> Please open issues and pull requests there.

A Go library for creating and using JWTs via DNS TXT records.

[![Apache V2 License](http://img.shields.io/badge/license-Apache%20V2-blue.svg)](https://github.com/xmidt-org/dnstxtjwt/blob/main/LICENSE)
[![GitHub Release](https://img.shields.io/github/release/xmidt-org/dnstxtjwt.svg)](https://github.com/xmidt-org/dnstxtjwt/releases)
[![GoDoc](https://pkg.go.dev/badge/github.com/xmidt-org/dnstxtjwt)](https://pkg.go.dev/github.com/xmidt-org/dnstxtjwt)

## Features

- Able to create a DNS TXT record from a []byte (presumed to be a JWT).
- Client is able to resolve and return the JWT if valid.

## Installation

To install the library, use `go get`:

```sh
go get github.com/xmidt-org/dnstxtjwt
```
