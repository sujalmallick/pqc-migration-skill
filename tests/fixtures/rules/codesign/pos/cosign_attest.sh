#!/usr/bin/env sh
cosign attest --predicate sbom.json --type spdxjson ghcr.io/org/app:v1
