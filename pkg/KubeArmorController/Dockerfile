# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Authors of KubeArmor

# Build the manager binary
FROM golang:1.26.12@sha256:2c0eaf6743e8e92dbd002be17345b4abe0579a4c76cb393d2bd7cf1c6d23f8bb AS builder
ARG GOFIPS140=v1.0.0
ENV GOFIPS140=${GOFIPS140}
ARG GOFLAGS=""
ENV GOFLAGS=${GOFLAGS}

WORKDIR /workspace
# Copy the Go Modules manifests
COPY go.mod go.mod
COPY go.sum go.sum
# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download && go mod verify

# Copy the go source
COPY cmd/ cmd/
COPY api/ api/
COPY internal/ internal/
COPY handlers/ handlers/
COPY informer/ informer/
COPY types/ types/
COPY common/ common/

# Build
RUN CGO_ENABLED=0 GO111MODULE=on GOPROXY=off go build -a -o manager ./cmd

# Build controller with scratch as base image
FROM scratch AS controller
ENV GODEBUG=fips140=only
WORKDIR /
COPY --from=builder --chown=1000:1000 /workspace/manager .
USER 1000:1000
ENTRYPOINT ["/manager"]

# Build controller with ubi as base image
FROM redhat/ubi10-micro@sha256:1521ee33ad17174d49e378027232eaf0ca114288e4db3a1d9e6a1a73febfd805 AS controller-ubi

ARG VERSION=latest
ENV GODEBUG=fips140=only

LABEL name="kubearmor-controller" \
      vendor="KubeArmor" \
      maintainer="Achref Ben Saad, Aryan Sharma, Aryan Bakliwal" \
      version=${VERSION} \
      release=${VERSION} \
      summary="kubearmor-controller container image based on redhat ubi" \
      description="kubearmor-controller container image based on redhat ubi"

WORKDIR /
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=1000:1000 /workspace/manager .
COPY LICENSE /licenses/license.txt

USER 1000:1000
ENTRYPOINT ["/manager"]
