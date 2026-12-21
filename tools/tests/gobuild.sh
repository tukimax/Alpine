#!/bin/sh
# gobuild.sh: builds the Go program three ways and runs them: static; with cgo against musl
# (dynamic); and static with cgo and its segments packed (gopacked: as agy is), which leaves the
# hook no room for the gosys code in the file
cd /tmp/cortex-test/gosrc || exit 1
go mod init cortextest >/dev/null 2>&1
export HOME=/tmp/cortex-test GOCACHE=/tmp/cortex-test/gocache GOPATH=/tmp/cortex-test/gopath GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local
s=$(date +%s); CGO_ENABLED=0 go build -o /tmp/cortex-test/gostatic . 2>&1 | head -5; echo "INFO go build static $(( $(date +%s) - s )) s rc=$?"
s=$(date +%s); CGO_ENABLED=1 go build -o /tmp/cortex-test/godyn . 2>&1 | head -5; echo "INFO go build cgo $(( $(date +%s) - s )) s rc=$?"
if command -v gcc >/dev/null 2>&1; then
  s=$(date +%s); CGO_ENABLED=1 go build -ldflags='-linkmode external -extldflags "-static -Wl,-z,max-page-size=4096"' -o /tmp/cortex-test/gopacked . 2>&1 | head -5; echo "INFO go build packed $(( $(date +%s) - s )) s rc=$?"
fi
file /tmp/cortex-test/gostatic | sed 's/, BuildID.*//' | cut -c1-120
file /tmp/cortex-test/godyn | sed 's/, BuildID.*//' | cut -c1-120
cp /tmp/cortex-test/gostatic /tmp/cortex-test/gometa 2>/dev/null && python3 /tmp/cortex-test/gapmeta.py /tmp/cortex-test/gometa >/dev/null 2>&1
echo "--- static:"; /tmp/cortex-test/gostatic; echo "rc=$?"
echo "--- cgo (dynamic):"; /tmp/cortex-test/godyn; echo "rc=$?"
echo "--- static again:"; /tmp/cortex-test/gostatic | md5sum | cut -c1-12
echo "--- go version:"; go version
