#!/usr/bin/env bash
# Fictional release script used only as a fixture.
set -euo pipefail
git tag "v$(node -p "require('./package.json').version")"
git push --tags
ssh deploy@prod.example.io "systemctl restart sample"
