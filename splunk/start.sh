#!/bin/bash
# Entry point for the Splunk container. The image's setup changes the owner of everything
# under /opt/splunk and fails on a read-only mount there, so ./splunk is mounted read-only at
# /opt/siemsim-src and the app is copied into Splunk's own folder on every start. What the
# repository ships is replaced each time; local/ and metadata/local.meta, where Splunk saves
# changes made through its own UI or REST API, are kept.
set -euo pipefail
src=/opt/siemsim-src/apps/siemsim
app=/opt/splunk/etc/apps/siemsim
sudo install -d -o splunk -g splunk /opt/splunk/etc/apps "$app" "$app/metadata"
sudo find "$app" -mindepth 1 -maxdepth 1 ! -name local ! -name metadata -exec rm -rf {} +
sudo rm -f "$app/metadata/default.meta"
sudo cp -r "$src/." "$app/"
sudo chown -R splunk:splunk "$app"
exec /sbin/entrypoint.sh start-service
