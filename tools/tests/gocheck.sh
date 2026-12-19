#!/bin/sh
# gocheck.sh NAME PROGRAM OUTPUT: checks what the Go program of tools/tests/gosrc prints and prints
# PASS / FAIL lines named NAME-check. OUTPUT is the file the program wrote its lines to (each
# "name: value"), PROGRAM the path the program is expected to name as its own (/tmp/cortex-test/...,
# as the programs of a copy see it). The program must have run from the directory of its sources.
[ -n "$3" ] || { echo "usage: gocheck.sh NAME PROGRAM OUTPUT-FILE" >&2; exit 2; }
name=$1
out=$(tr -d '\0' < "$3")   # the raw getcwd() buffer ends in a NUL
gock() { line=$(printf '%s\n' "$out" | grep -m1 "^$1: "); got=${line#"$1: "}; if [ "$got" = "$2" ]; then echo "PASS $name-$1"; else echo "FAIL $name-$1: got [$got] want [$2]"; fi; }
gock readfile "3.24.1 <nil>"
gock cwd /tmp/cortex-test/gosrc
gock exe "$2"
gock proc-exe "$2"
gock stat ok
gock stat-missing ok
gock exec "go-exec-ok <nil>"
gock exec-custom-env "go-custom-env-ok <nil>"
gock exec-missing true
gock syscall-getcwd "/tmp/cortex-test/gosrc <nil>"
gock readdir "true <nil>"
gock glob true
gock cpu "$(nproc) go: $(go version | awk '{print $3}')"
gock goroutines true   # goroutines making calls of their own at the same time answer as the main one
