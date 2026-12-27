#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Authors of KubeArmor

echo "RUNTIME="$RUNTIME

# Pin k3s: from v1.37.3, pods/binding may not add AppArmor annotations
# (kubernetes/kubernetes#143312), which the kubearmor-controller webhook does,
# so pods can't be scheduled in AppArmor mode. Override with INSTALL_K3S_VERSION.
export INSTALL_K3S_VERSION=${INSTALL_K3S_VERSION:-v1.37.2+k3s1}
echo "INSTALL_K3S_VERSION="$INSTALL_K3S_VERSION

if [ "$RUNTIME" == "crio" ]; then
    status=$(systemctl is-active crio)
    if [ "$status" == "active" ]; then
        echo "CRI-O is already installed."
    else
        echo "CRI-O is not installed"
        ./contribution/self-managed-k8s/crio/install_crio.sh
    fi
fi

./contribution/k3s/install_k3s.sh
