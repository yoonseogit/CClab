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
	//flag.String()은 문자열 포인터(*string)를 반환.
	// binPath의 타입은 *string이고 실제 문자열을 얻으려면 *binPath처럼 역참조(dereference)해야함.
	//변수 앞의 *은 역참조 : 포인터가 가리키는 실제 값을 가져와라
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

	ex, err := link.OpenExecutable(*binPath)
	//uprobe를 붙일 실행 파일을 연다. link.OpenExecutable은 특정 ELF 실행 파일에 uprobe/uretprobe를 attach하기 위한 객체를 만듬
	//uprobe는 실행 파일의 특정 함수에 붙기 때문에 먼저 실행 파일을 열어야한다. OpenExecutable()은 파일을 열어 ex라는 객체를 만든다.
	//후에 ㅣ,err := ex.Uprobe()처럼 사용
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

	//attach라는 로컬 함수 정의. 반복되는 uprobe/uretprove attach 코드를 줄이기 위함.
	attach := func(name string, prog *ebpf.Program, ret bool) { //attach할 함수 심볼 이름, 붙일 eBPF 프로그램, false면 함수 진입 uprobe, true면 함수 종료 uretporbe
		var l link.Link //attach 결과로 만들어지는 link 객체를 담을 변수. 프로그램 종료시 Close()해서 detach해야 하는 것에 주의
		var err error   //attach 과정에서 발생할 수 있는 에러를 담는 변수
		if ret {        //ret 값이 true인지 확인. true면 함수가 끝나는 시점에 붙이는 uretprobe 사용
			l, err = ex.Uretprobe(name, prog, nil) //지정한 실행 파일 `ex` 안의 `name` 함수에 uretprobe를 붙임. 해당 함수가 return될 때 `prog` eBPF 프로그램이 실행
		} else { // ret 값이 false. 함수 진입 시점에 붙이는 일반 uprobe 사용
			l, err = ex.Uprobe(name, prog, nil) //지정한 실행 파일 `ex` 안의 name 함수에 uprobe를 붙임. 해당 함수가 호출되어 들어갈 때 `prog` eBPF 프로그램이 실행
		}
		if err != nil {
			log.Fatalf("attaching %s: %s", name, err)
		}
		links = append(links, l) //성공적으로 attach된 link를 links 슬라이스에 저장
	}

	//위의 attach 실제 호출부
	attach(readUserSym, objs.TraceReadUserEnter, false)
	//TraceReadUserEnter는 bpf2go가 자동 생성한 bpfObjects 구조체 안에 있는 eBPF 프로그램 객체
	attach(readUserSym, objs.TraceReadUserExit, true)
	attach(readFixedSym, objs.TraceReadFixedEnter, false)
	attach(readFixedSym, objs.TraceReadFixedExit, true)

	lsm, err := link.AttachLSM(link.LSMOptions{Program: objs.EnforceFileOpen})
	//obj.EnforceFileOpen eBPF 프로그램을 LSM hook에 attach. monitoring.c의 lsm/file_open 프로그램을 커널의 파일 열기 경로에 붙이는 부분
	//성공시 `lsm`은 나중에 detach/close할 link 객체가 됨
	if err != nil {
		log.Fatalf("attaching lsm/file_open: %s", err)
	}
	defer lsm.Close()

	rd, err := ringbuf.NewReader(objs.Events) //BPF map 중 `Events` ring buffer를 읽는 Go reader를 만듬. `events` map에 이벤트를 쓰면 Go 쪽에서는 rd.Read()로 받음
	if err != nil {
		log.Fatalf("opening ringbuf reader: %s", err)
	}
	defer rd.Close()

	go func() { //별도 goroutine을 실행. `Ctrl+C`나 SIGTERM이 오면 stopper 채널에 신호가 들어오고, rd.Close() 호출.
		<-stopper
		_ = rd.Close()
	}()

	log.Printf("attached uprobes: user=%q fixed=%q", readUserSym, readFixedSym) // 지정된 ROS2 실행 파일에서 발생하는 파일 열기 이벤트를 기다린다는 로그.
	log.Printf("waiting for file_open events from %s", *binPath)                //binPath는 포인터이므로 *binPath(역참조)로 실제 문자열 값을 꺼냄

	var event bpfEvent //BPF에서 보낸 이벤트 데이터를 담을 Go 구조체 변수. `bpfEvent`는 bpf2go가 C의 struct event를 바탕으로 생성한 타입
	for {              //무한 루프 시작. 프로그램이 종료 신호를 받을 때까지 ring buffer 이벤트를 계속 읽음.
		record, err := rd.Read() //ring buffer에서 이벤트 하나를 읽음. 이벤트가 없으면 보통 여기서 blocking 상태로 대기.
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				//읽기 중 에러 처리. ringbuf.ErrClosed면 위 goroutine에서 rd.Close()가 호출된 상황(종료 신호를 받음)이므로 로그를 찍고 main()을 끝냄.
				log.Println("received signal, exiting")
				return
			}
			log.Printf("reading ringbuf: %s", err) //다른 에러면 로그만 찍고 루프를 계속 돌림.
			continue
		}

		if err := binary.Read(bytes.NewBuffer(record.RawSample), binary.LittleEndian, &event); err != nil {
			//BPF에서 넘어온 raw byte 데이터를 bpfEvent 구조체로 해석. BPF/C 구조체 메모리 레이아웃을 Go 구조체로 읽는 부분.
			log.Printf("decoding event: %s", err)
			continue
		}

		action := "UNKNOWN"              //기본 action 문자열을 UNKNOWN으로 둠. 아래 조건에 맞는 값이 오지 않으면 그대로 UNKNOWN으로 출력
		if event.Action == actionAllow { //BPF 이벤트의 action 값이 1이면 허용 이벤트로 해석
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
