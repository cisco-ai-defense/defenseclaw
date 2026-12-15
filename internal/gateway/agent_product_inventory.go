// Copyright 2026 Cisco Systems, Inc. and its affiliates
// SPDX-License-Identifier: Apache-2.0

package gateway

import (
	"sort"
	"strings"

	"github.com/defenseclaw/defenseclaw/internal/avcagentid"
	"github.com/defenseclaw/defenseclaw/internal/inventory"
)

type productInventorySurface struct {
	ID, Connector, ProductKey, Vendor string
	Installations                     []avcagentid.ProductInstallation
}

func canonicalSurfaceConnector(connector string) string {
	switch connector = canonicalConnectorRulePackKey(connector); connector {
	case "cowork", "claudecowork":
		return "claudecode"
	default:
		return connector
	}
}

func productInventorySurfaces(cmid string, found []inventory.AgentInstall) []productInventorySurface {
	byProduct := make(map[string]*productInventorySurface)
	seenLocations := make(map[[2]string]struct{})
	for _, item := range found {
		connector := canonicalSurfaceConnector(item.Connector)
		if item.Kind == "application" && avcagentid.InstallClassSlug(connector, item.Path, avcagentid.TypeApp) == "claude-desktop" {
			connector = "claudedesktop"
		}
		key := avcagentid.ProductKey(connector)
		if key == "" || strings.TrimSpace(item.Path) == "" {
			continue
		}
		if item.Kind == "editor_extension" && avcagentid.InstallClassSlug(connector, item.Path, avcagentid.TypeIDEExtension) == "" {
			continue
		}
		id := avcagentid.ProductSurfaceID(cmid, connector)
		if id == "" {
			continue
		}
		location := [2]string{key, item.Path}
		if _, exists := seenLocations[location]; exists {
			continue
		}
		seenLocations[location] = struct{}{}
		surface := byProduct[key]
		if surface == nil {
			surface = &productInventorySurface{ID: id, Connector: connector, ProductKey: key, Vendor: item.Vendor}
			byProduct[key] = surface
		}
		surface.Installations = append(surface.Installations, avcagentid.ProductInstallation{
			Location: item.Path, Version: item.Version, FormFactor: productInstallationFormFactor(item.Kind),
		})
	}
	out := make([]productInventorySurface, 0, len(byProduct))
	for _, surface := range byProduct {
		sort.Slice(surface.Installations, func(i, j int) bool {
			return surface.Installations[i].Location < surface.Installations[j].Location
		})
		out = append(out, *surface)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ProductKey < out[j].ProductKey })
	return out
}

func productInstallationFormFactor(kind string) string {
	switch kind {
	case "application":
		return "APP"
	case "binary":
		return "CLI"
	case "editor_extension":
		return "IDE_EXTENSION"
	case "package", "package_manifest":
		return "PACKAGE"
	default:
		return ""
	}
}
