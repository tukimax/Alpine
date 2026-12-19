package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

func main() {
	b, err := os.ReadFile("/etc/alpine-release")
	fmt.Println("readfile:", strings.TrimSpace(string(b)), err)
	wd, _ := os.Getwd()
	fmt.Println("cwd:", wd)
	ex, _ := os.Executable()
	fmt.Println("exe:", ex)
	l, _ := os.Readlink("/proc/self/exe")
	fmt.Println("proc-exe:", l)
	if st, err := os.Stat("/etc/alpine-release"); err == nil && st.Size() > 0 {
		fmt.Println("stat: ok")
	} else {
		fmt.Println("stat: FAIL", err)
	}
	if _, err := os.Stat("/no/such/file-zzz"); !os.IsNotExist(err) {
		fmt.Println("stat-missing: FAIL", err)
	} else {
		fmt.Println("stat-missing: ok")
	}
	out, err := exec.Command("/bin/echo", "go-exec-ok").CombinedOutput()
	fmt.Println("exec:", strings.TrimSpace(string(out)), err)
	cmd := exec.Command("/bin/echo", "go-custom-env-ok")
	cmd.Env = []string{"ONLY=1"}
	out, err = cmd.CombinedOutput()
	fmt.Println("exec-custom-env:", strings.TrimSpace(string(out)), err)
	_, err = exec.Command("/no/such/prog").Output()
	fmt.Println("exec-missing:", err != nil)
	var cwd [4096]byte
	n, e := syscall.Getcwd(cwd[:])
	fmt.Println("syscall-getcwd:", string(cwd[:n]), e)
	fd, e := syscall.Open("/etc/alpine-release", syscall.O_RDONLY, 0)
	fmt.Println("syscall-open:", fd >= 0, e)
	if fd >= 0 {
		syscall.Close(fd)
	}
	entries, err := os.ReadDir("/etc/apk")
	fmt.Println("readdir:", len(entries) > 0, err)
	links, _ := filepath.Glob("/etc/apk/*")
	fmt.Println("glob:", len(links) > 0)
	fmt.Println("cpu:", runtime.NumCPU(), "go:", runtime.Version())
	// goroutines that make calls of their own at the same time: each reads the file and asks for
	// the working directory; "goroutines: ok" when all answered as the main goroutine did
	done := make(chan bool)
	for i := 0; i < 8; i++ {
		go func() {
			s, err := os.ReadFile("/etc/alpine-release")
			w, e := os.Getwd()
			done <- len(s) == 7 && err == nil && e == nil && w == wd
		}()
	}
	ok := true
	for i := 0; i < 8; i++ {
		if !<-done {
			ok = false
		}
	}
	fmt.Println("goroutines:", ok)
}
