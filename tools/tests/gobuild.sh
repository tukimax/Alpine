#!/bin/sh
# gobuild.sh: builds the Go program twice (static, and with cgo against musl: dynamic) and runs both
cd /tmp/cortex-test/gosrc || exit 1
go mod init cortextest >/dev/null 2>&1
export HOME=/tmp/cortex-test GOCACHE=/tmp/cortex-test/gocache GOPATH=/tmp/cortex-test/gopath GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local
s=$(date +%s); CGO_ENABLED=0 go build -o /tmp/cortex-test/gostatic . 2>&1 | head -5; echo "INFO go build static $(( $(date +%s) - s )) s rc=$?"
s=$(date +%s); CGO_ENABLED=1 go build -o /tmp/cortex-test/godyn . 2>&1 | head -5; echo "INFO go build cgo $(( $(date +%s) - s )) s rc=$?"
file /tmp/cortex-test/gostatic | sed 's/, BuildID.*//' | cut -c1-120
file /tmp/cortex-test/godyn | sed 's/, BuildID.*//' | cut -c1-120
echo "--- static:"; /tmp/cortex-test/gostatic; echo "rc=$?"
echo "--- cgo (dynamic):"; /tmp/cortex-test/godyn; echo "rc=$?"
echo "--- static again:"; /tmp/cortex-test/gostatic | md5sum | cut -c1-12
echo "--- go version:"; go version
