// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Authors of KubeArmor

package bpflsm

import (
	"strings"

	tp "github.com/kubearmor/KubeArmor/KubeArmor/types"
)

func handleAllNetworkRule(protocols *[]tp.NetworkProtocolType) {
	allProtocols := []tp.NetworkProtocolType{}

	allWithNoFromSourceAllow := false
	allWithNoFromSourceBlock := false
	allWithNoFromSourceAudit := false

	sourcesBlock := map[tp.MatchSourceType]string{}
	sourcesAllow := map[tp.MatchSourceType]string{}
	sourcesAudit := map[tp.MatchSourceType]string{}

	for _, net := range *protocols {
		if strings.ToUpper(net.Protocol) == "ALL" {
			if len(net.FromSource) == 0 {
				if net.Action == "Allow" && !allWithNoFromSourceAllow {
					for r := range netType {
						allProtocols = append(allProtocols, tp.NetworkProtocolType{
							Protocol: r,
							Action:   net.Action,
						})
					}
					allWithNoFromSourceAllow = true
				} else if net.Action == "Block" && !allWithNoFromSourceBlock {
					for r := range netType {
						allProtocols = append(allProtocols, tp.NetworkProtocolType{
							Protocol: r,
							Action:   net.Action,
						})
					}
					allWithNoFromSourceBlock = true
				} else if net.Action == "Audit" && !allWithNoFromSourceAudit {
					for r := range netType {
						allProtocols = append(allProtocols, tp.NetworkProtocolType{
							Protocol: r,
							Action:   net.Action,
						})
					}
					allWithNoFromSourceAudit = true
				}
			} else {
				for _, src := range net.FromSource {
					if _, ok := sourcesAllow[src]; !ok && net.Action == "Allow" {
						sourcesAllow[src] = net.Action
					}
					if _, ok := sourcesBlock[src]; !ok && net.Action == "Block" {
						sourcesBlock[src] = net.Action
					}
					if _, ok := sourcesAudit[src]; !ok && net.Action == "Audit" {
						sourcesAudit[src] = net.Action
					}
				}
			}
		}
	}

	// add all with fromsource rules

	if len(sourcesAllow) > 0 {
		sources := []tp.MatchSourceType{}
		for src := range sourcesAllow {
			sources = append(sources, src)
		}
		for r := range netType {
			allProtocols = append(allProtocols, tp.NetworkProtocolType{
				Protocol:   r,
				Action:     "Allow",
				FromSource: sources,
			})
		}
	}

	if len(sourcesBlock) > 0 {
		sources := []tp.MatchSourceType{}
		for src := range sourcesBlock {
			sources = append(sources, src)
		}
		for r := range netType {
			allProtocols = append(allProtocols, tp.NetworkProtocolType{
				Protocol:   r,
				Action:     "Block",
				FromSource: sources,
			})
		}
	}

	if len(sourcesAudit) > 0 {
		sources := []tp.MatchSourceType{}
		for src := range sourcesAudit {
			sources = append(sources, src)
		}
		for r := range netType {
			allProtocols = append(allProtocols, tp.NetworkProtocolType{
				Protocol:   r,
				Action:     "Audit",
				FromSource: sources,
			})
		}
	}

	*protocols = append(*protocols, allProtocols...)

}
