# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Authors of KubeArmor

FROM docker.io/golang:1.26.12@sha256:2c0eaf6743e8e92dbd002be17345b4abe0579a4c76cb393d2bd7cf1c6d23f8bb AS builder
ARG GOARCH
ARG GOOS
ARG GOFIPS140=v1.0.0
ENV GOFIPS140=${GOFIPS140}
ARG GOFLAGS=""
ENV GOFLAGS=${GOFLAGS}

WORKDIR /KubeArmor

RUN apt-get update && apt-get install -y clang llvm make gcc curl libelf-dev libbpf-dev

RUN arch=$(uname -m) bpftool_version=v7.3.0 && \
    if [ "$arch" = "aarch64" ]; then \
        arch=arm64; \
    elif [ "$arch" = "x86_64" ]; then \
        arch=amd64; \
    fi && \
    curl -LO https://github.com/libbpf/bpftool/releases/download/$bpftool_version/bpftool-$bpftool_version-$arch.tar.gz && \
    tar -xzf bpftool-$bpftool_version-$arch.tar.gz -C /usr/local/bin && \
    chmod +x /usr/local/bin/bpftool

# relative deps required by the operator
ADD deployments deployments
ADD KubeArmor KubeArmor
ADD pkg/KubeArmorController pkg/KubeArmorController

RUN if [ ! -f /KubeArmor/KubeArmor/BPF/vmlinux.h ]; then \
        if [ -f /sys/kernel/btf/vmlinux ]; then \
            bpftool btf dump file /sys/kernel/btf/vmlinux format c > /KubeArmor/KubeArmor/BPF/vmlinux.h || true; \
        fi \
    fi && \
    cd /KubeArmor/KubeArmor/utils/bpflsmprobe && go generate ./...

# KubeArmorOperator directory
ARG OPERATOR_DIR=pkg/KubeArmorOperator
WORKDIR /KubeArmor/$OPERATOR_DIR

# Copy the Go Modules manifests
COPY $OPERATOR_DIR/go.mod go.mod
COPY $OPERATOR_DIR/go.sum go.sum
# Copy the go source

# cache deps before building and copying source so that we don't need to re-download as much
# and so that source changes don't invalidate our downloaded layer
RUN go mod download

COPY $OPERATOR_DIR/api api
COPY $OPERATOR_DIR/client client
COPY $OPERATOR_DIR/cmd cmd
COPY $OPERATOR_DIR/common common
COPY $OPERATOR_DIR/cert cert
COPY $OPERATOR_DIR/internal/controller internal/controller
COPY $OPERATOR_DIR/enforcer enforcer
COPY $OPERATOR_DIR/k8s k8s
COPY $OPERATOR_DIR/runtime runtime
COPY $OPERATOR_DIR/seccomp seccomp
COPY $OPERATOR_DIR/recommend recommend
COPY $OPERATOR_DIR/hook hook
COPY $OPERATOR_DIR/utils utils


# Build
RUN CGO_ENABLED=0 GOOS=${GOOS} GOARCH=${GOARCH} GO111MODULE=on go build -a -o operator ./cmd/operator
RUN CGO_ENABLED=0 GOOS=${GOOS} GOARCH=${GOARCH} GO111MODULE=on go build -a -o snitch ./cmd/snitch-cmd
RUN CGO_ENABLED=0 GOOS=${GOOS} GOARCH=${GOARCH} GO111MODULE=on go build -a -o hook/hook ./hook

# Build operator image with scratch as base image
FROM scratch AS operator
ENV GODEBUG=fips140=only
ARG OPERATOR_DIR=pkg/KubeArmorOperator
COPY --from=builder --chown=1000:1000 /KubeArmor/$OPERATOR_DIR/operator /operator
USER 1000:1000
ENTRYPOINT ["/operator"]

# Build operator image with ubi as base image
FROM redhat/ubi10-micro@sha256:1521ee33ad17174d49e378027232eaf0ca114288e4db3a1d9e6a1a73febfd805 AS operator-ubi

ARG VERSION=latest
ENV GODEBUG=fips140=only

LABEL name="kubearmor-operator" \
      vendor="KubeArmor" \
      maintainer="Achref Ben Saad, Aryan Sharma, Aryan Bakliwal" \
      version=${VERSION} \
      release=${VERSION} \
      summary="kubearmor-operator container image based on redhat ubi" \
      description="kubearmor-operator to deploy and manage KubeArmor"

ARG OPERATOR_DIR=pkg/KubeArmorOperator
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder --chown=1000:1000 /KubeArmor/$OPERATOR_DIR/operator /operator
COPY LICENSE /licenses/license.txt

USER 1000:1000

ENTRYPOINT ["/operator"]

# Build snitch with scratch as base image
FROM scratch AS snitch
ENV GODEBUG=fips140=only
ARG OPERATOR_DIR=pkg/KubeArmorOperator
COPY --from=builder /KubeArmor/$OPERATOR_DIR/snitch /snitch
COPY --from=builder /KubeArmor/$OPERATOR_DIR/hook/hook /hook
ENTRYPOINT ["/snitch"]

# Build snitch with ubi as base image
FROM redhat/ubi10-micro@sha256:1521ee33ad17174d49e378027232eaf0ca114288e4db3a1d9e6a1a73febfd805 AS snitch-ubi

ARG VERSION=latest
ENV GODEBUG=fips140=only

LABEL name="kubearmor-snitch" \
      vendor="KubeArmor" \
      maintainer="Achref Ben Saad, Aryan Sharma, Aryan Bakliwal" \
      version=${VERSION} \
      release=${VERSION} \
      summary="kubearmor-snitch container image based on redhat ubi" \
      description="KubeArmor-Snitch, A CLI Utility to Detect node related information for KubeArmor"

ARG OPERATOR_DIR=pkg/KubeArmorOperator
COPY --from=builder /KubeArmor/$OPERATOR_DIR/snitch /snitch
COPY --from=builder /KubeArmor/$OPERATOR_DIR/hook/hook /hook
COPY LICENSE /licenses/license.txt

ENTRYPOINT ["/snitch"]
