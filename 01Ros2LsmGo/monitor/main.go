//go:build amd64

//Go build constraint: 이 파일은 amd64 아키텍처에서만 빌드한다.

package main //이 Go 파일이 main 패키지에 속한다. package main은 실행 파일을 만들 때 쓰는 패키지. 이 코드는 라이브러리가 아닌 실행 프로그램이다.

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

const (
	actionAllow  = 1
	actionDeny   = 2
	actionEnter  = 3
	actionLSMHit = 4
)

// $BPF_CLANG and $BPF_CFLAGS are set by the Makefile.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc $BPF_CLANG -cflags $BPF_CFLAGS -no-strip -target amd64 -type event bpf monitoring.c

//아래의 go:generate 명령에 필요한 환경변수 설명. BPF_CLANG, BPF_CFLAGS는 직접 여기서 정하지 않고 Makefile에서 설정.
//실행할 명령. bpf2go를 실행해서 monitoring.c를 컴파일하고 Go에서 쓸 수 있는 형태로 변환

func main() {
	binPath := flag.String("bin", "../ros2_ws/install/file_test_node/lib/file_test_node/file_reader_node", "ROS2 node executable path")
	flag.Parse()

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	if err := rlimit.RemoveMemlock(); err != nil {
		//rlimit.RemoveMemlock() : BPF 프로그램을 로드할 때 필요한 메모리 잠금 제한을 제거. BPF 프로그램은 커널에 로드되므로 충분한 메모리 잠금 제한이 필요.
		// 이 함수를 호출하면 현재 프로세스의 메모리 잠금 제한을 제거. 이후 생성될 eBPF Map과 프로그램이 메모리 제한 때문에 실패하지 않도록 미리 환경을 준비
		//`nil`은 '아무것도 가리키지 않음'을 뜻 함. err가 nil이 아니다 = 에러가 있다 = 실패했다
		log.Fatalf("removing memlock: %s", err) // memlock 제한 제거에 실패하면 에러 메시지를 출력하고 프로그램을 종료. Fatalf는 로그를 찍고 os.Exit(1)로 종료한다.
	}

	objs := bpfObjects{} //bpf2go가 생성한 bpfObject 구조체를 만듬. 이 구조체 안에는 C 코드에서 정의한 BPF 프로그램과 map들이 Go 필드로 들어있다. 예를 들어 objs.events로 monitoring.c에서 정의한 eBPF map을 사용 가능
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("loading BPF objects: %s", err)
	}
	defer objs.Close() //defer는 함수가 끝날 때 실행되도록 예약. main() 함수가 끝날 때 BPF 객체들을 닫도록 예약

	readUserSym, err := findSymbol(*binPath, "read_user_file_callback")
	//binPath 실행 파일에서 read_user_file_callback이 포함된 실제 심볼 이름을 찾음.
	// Cpp/ROS2 빌드에서는 함수 이름이 name mangling되어 실제 ELF 심볼명이 길고 복잡해질 수 있기 때문에 contains 방식으로 찾는다.
	if err != nil {
		log.Fatal(err)
	}
	readFixedSym, err := findSymbol(*binPath, "read_fixed_file_callback") //binPath 실행 파일에서 read_fixed_file_callback이 포함된 실제 심볼 이름을 찾음
	if err != nil {
		log.Fatal(err)
	}

	ex, err := link.OpenExecutable(*binPath) //uprobe를 붙일 실행 파일을 연다. link.OpenExecutable은 특정 ELF 실행 파일에 uprobe/uretprobe를 attach하기 위한 객체를 만듬
	if err != nil {
		log.Fatalf("opening executable %q: %s", *binPath, err)
	}

	links := []link.Link{}
	//[]는 슬라이스. 고정되지 않은 크기의 배열.
	// link.Link는 cilium/ebpf의 link 패키지에서 정의한 인터페이스(interface). 위의 ex.Uprobe(...) 등의 Attach 객체의 타입
	defer func() { //익명 함수를 defer로 등록
		for _, l := range links { //links 슬라이스 안에 있는 모든 link
			_ = l.Close() //각 link를 닫고 반환되는 에러는 `_`로 버림
		}
	}()

	attach := func(name string, prog *ebpf.Program, ret bool) {
		var l link.Link
		var err error
		if ret {
			l, err = ex.Uretprobe(name, prog, nil)
		} else {
			l, err = ex.Uprobe(name, prog, nil)
		}
		if err != nil {
			log.Fatalf("attaching %s: %s", name, err)
		}
		links = append(links, l)
	}

	attach(readUserSym, objs.TraceReadUserEnter, false)
	attach(readUserSym, objs.TraceReadUserExit, true)
	attach(readFixedSym, objs.TraceReadFixedEnter, false)
	attach(readFixedSym, objs.TraceReadFixedExit, true)

	lsm, err := link.AttachLSM(link.LSMOptions{Program: objs.EnforceFileOpen})
	if err != nil {
		log.Fatalf("attaching lsm/file_open: %s", err)
	}
	defer lsm.Close()

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("opening ringbuf reader: %s", err)
	}
	defer rd.Close()

	go func() {
		<-stopper
		_ = rd.Close()
	}()

	log.Printf("attached uprobes: user=%q fixed=%q", readUserSym, readFixedSym)
	log.Printf("waiting for file_open events from %s", *binPath)

	var event bpfEvent
	for {
		record, err := rd.Read()
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				log.Println("received signal, exiting")
				return
			}
			log.Printf("reading ringbuf: %s", err)
			continue
		}

		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			log.Printf("decoding event: %s", err)
			continue
		}

		action := "UNKNOWN"
		if event.Action == actionAllow {
			action = "ALLOW"
		} else if event.Action == actionDeny {
			action = "DENY"
		} else if event.Action == actionEnter {
			action = "ENTER"
		} else if event.Action == actionLSMHit {
			action = "LSM_HIT"
		}

		log.Printf("[%s] pid=%d tid=%d callback=%s path=%s",
			action,
			event.Pid,
			event.Tid,
			unix.ByteSliceToString(event.Callback[:]),
			unix.ByteSliceToString(event.Path[:]),
		)
	}
}

func findSymbol(path string, contains string) (string, error) {
	f, err := elf.Open(path)
	if err != nil {
		return "", fmt.Errorf("opening ELF %q: %w", path, err)
	}
	defer f.Close()

	syms, err := f.Symbols()
	if err != nil {
		return "", fmt.Errorf("reading symbols from %q: %w", path, err)
	}

	for _, sym := range syms {
		if strings.Contains(sym.Name, contains) {
			return sym.Name, nil
		}
	}

	dynSyms, _ := f.DynamicSymbols()
	for _, sym := range dynSyms {
		if strings.Contains(sym.Name, contains) {
			return sym.Name, nil
		}
	}

	return "", fmt.Errorf("symbol containing %q not found in %s; rebuild the ROS2 node with symbols", contains, path)
}
