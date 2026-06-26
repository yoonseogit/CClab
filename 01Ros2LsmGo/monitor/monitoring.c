//go:build ignore
//일반 Go 빌드 대상에서 제외됨을 명시. bpf2go가 eBPF C 코드를 Go 코드로 따로 컴파일
//C 컴파일러 입장에서는 그냥 주석, Go 도구는 이 형태의 주석을 특별하게 해석
//ignore라는 빌드 태그는 일반적인 go build 대상에서 이 파일을 제외하라는 의미

#include "vmlinux.h" //커널 타입 정의(커널 내부 구조체 정의)가 들어있는 헤더. struct file, sturct path 같은 커널 구조체를 eBPF C 코드에서 쓰기 위해 필요.
//eBPF helper, CO-RE, tracing 관련 매크로와 함수를 가져옴. SEC(), BPF_PROG(), bpf_get_current_pid_tgid(), bpf_ringbuf_*
#include <bpf/bpf_core_read.h> //BPF CO-RE 관련 매크로와 함수를 가져옴. BPF_CORE_READ(), BPF_CORE_READ_STR_INTO(), BPF_CORE_READ_INTO() 등. eBPF 프로그램에 흔히 포함
#include <bpf/bpf_helpers.h> //eBPF helper 관련 매크로와 함수를 가져옴. SEC(), BPF_PROG(), bpf_get_current_pid_tgid(), bpf_ringbuf_*
#include <bpf/bpf_tracing.h> //tracing 관련 매크로와 함수를 가져옴. SEC(), BPF_PROG(), bpf_get_current_pid_tgid(), bpf_ringbuf_*

//BPF 프로그램 라이선스 선언. SEC("license") 는 이 변수를 ELF 파일의 license 섹션에 넣으라는 의미. Dual MIT/GPL 은 MIT와 GPL 라이선스를 모두 허용한다는 의미. GPL 라이선스가 아니면 커널에서 로드되지 않음
char __license[] SEC("license") = "Dual MIT/GPL";

#define CALLBACK_NAME_LEN 32 //callback 이름은 최대 32 바이트로 저장
#define PATH_LEN 256 //파일 경로는 최대 256 바이트로 저장
#define EPERM 1 //linux errnodml EPERM 값 정의. 파일 열기 거부 시 return -EPERM;로 반환. EPERM은 "Operation not permitted" 의미
#define ACTION_ALLOW 1 //이벤트 종류 중 "허용됨"을 의미. 파일 열기를 허용했을 때 Go 사용자 공간으로 ACTION_ALLOW 이벤트를 보냄
#define ACTION_DENY 2 //이벤트 종류 중 "거부됨"을 의미. 파일 열기를 거부했을 때 Go 사용자 공간으로 ACTION_DENY 이벤트를 보냄
#define ACTION_ENTER 3 //이벤트 종류 중 "callback 진입"을 의미. callback에 진입했을 때 Go 사용자 공간으로 ACTION_ENTER 이벤트를 보냄
#define ACTION_LSM_HIT 4 //이벤트 종류 중 "LSM hook 도달"을 의미. LSM hook에 도달했을 때 Go 사용자 공간으로 ACTION_LSM_HIT 이벤트를 보냄

struct callback_info { //현재 실행 중인 callback 이름을 저장하는 구조체
	u8 name[CALLBACK_NAME_LEN]; //u8은 unsigned 8-bit integer, char와 동일. callback 이름은 최대 32 바이트로 저장
};

struct event { //커널의 eBPF 프로그램에서 Go 사용자 공간으로 전달할 이벤트 데이터 형식(구조체)
	u32 pid; //프로세스 ID. u32는 unsigned 32-bit integer, int와 동일
	u32 tid; //스레드 ID
	u8 callback[CALLBACK_NAME_LEN]; //callback 이름
	u8 path[PATH_LEN]; //파일 경로
	u8 action; //이벤트 종류 저장. 값 범위가 작아서 u8로 충분. ACTION_ALLOW, ACTION_DENY, ACTION_ENTER, ACTION_LSM_HIT 중 하나의 값 저장
};

struct { //이름 없는 구조체 정의. BPF map을 정의할 때 많이 쓰는 형식. 해시맵 BPF map 정의. key는 pid/ tid, value는 callback_info 구조체. 이 pid/tid는 지금 감시 대상 callback 안에 있다를 표시
	__uint(type, BPF_MAP_TYPE_HASH); //이 map의 타입을 hash map으로 지정. 즉 key-value 쌍으로 데이터를 저장
	__uint(max_entries, 10240); //최대 10240개의 entry를 저장할 수 있음. 최대 10240개의 pid/tid 상태를 추적 가능
	__type(key, u32); //key 타입을 u32로 지정. 나중의 코드를 보면 key는 pid 또는 tid로 사용됨. pid/tid는 u32 타입이므로 u32로 지정
	__type(value, struct callback_info); //value 타입을 callback_info 구조체로 지정.
} callback_map SEC(".maps"); //이 map의 이름은 callback_map. SEC(".maps")는 이 변수를 ELF 파일의 maps 섹션에 넣으라는 의미. eBPF 프로그램에서 BPF map을 정의할 때 반드시 SEC(".maps")를 붙여야 함

struct { //또 다른 이름 없는 구조체 정의
	__uint(type, BPF_MAP_TYPE_RINGBUF); //이 map의 타입을 ring buffer로 지정. ring buffer는 커널에서 사용자 공간으로 이벤트를 전달할 때 많이 사용
	__uint(max_entries, 1 << 24); //ring buffer의 크기 지정. 1<<24는 2의 24승. 16MB
} events SEC(".maps"); //ring buffer map의 이름은 events. SEC(".maps")이 있으므로 이것도 BPF map으로 등록됨


/* 
struct event 타입을 강제로 ELF/BTF 정보에 남기기 위한 줄. 이 변수는 실제 로직에서 쓰이지 않는다.
__attribute__((unused))는 컴파일러에게 변수가 쓰이지 않아도 경고를 보내지 말라고 명시
Go 쪽에서 bpf2go가 BPF 객체를 생성할 때 struct event의 타입 정보를 알아야 하기 때문이다.
실제 코드에서 struct event를 포인터 타입으로라도 참조해두면 타입 정보가 빠지지 않게 도와준다.
*/
const struct event *unused_event __attribute__((unused));

static __always_inline void copy_callback_name(u8 dst[CALLBACK_NAME_LEN], const u8 src[CALLBACK_NAME_LEN])
/*
copy_callback_name이라는 함수 정의. dst 배열에 src 배열의 내용을 복사.
static은 함수가 이 C 파일 안에서만 쓰인다는 뜻. __always_inline은 함수를 항상 인라인으로 컴파일하라는 의미 eBPF에서는 함수 호출보다 inline이 verifier 통과나 성는 면에서 유리
inline :  함수를 호출(함수 호출 비용 발생)하지 않고 함수 내용을 직접 삽입
void는 반환값이 없다는 뜻
verifier : 커널에서 실행해도 안전한지 검사하는 커널 내부 검사기
*/
{
	for (int i = 0; i < CALLBACK_NAME_LEN; i++) //고정 길이 배열 복사를 직접 함. 명시적 고정 길이 루프가 verifier가 이해하기 좋기 때문
		dst[i] = src[i];
}

static __always_inline void submit_event(struct callback_info *info, const u8 path[PATH_LEN], u8 action) 
/*
submit_event라는 함수 정의. 이벤트 하나를 생성해서 ring buffer에 넣음. go 사용자 프로그램으로 보낼 이벤트를 생성
*/
{
	struct event *evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
	/*bpf_ringbuf_reserve(RingBufferMap,필요한 크기,flags(0은 무옵션)) : ring buffer에 데이터를 기록할 공간을 먼저 예약(reserve).
	성공 : evt는 ring buffer 안의 예약된 공간을 가리킴. 실패 : NULL */
	u64 pid_tgid; //현재 pid와 tid를 저장할 변수 선언

	if (!evt) // evt가 NULL이면 ring buffer에 공간 예약 실패. 이 경우 이벤트를 생성하지 않고 그냥 return. ring buffer 공간 예약 성공 여부 판단
		return;

	pid_tgid = bpf_get_current_pid_tgid(); //bpf_get_current_pid_tgid() : 현재 실행 중인 프로세스의 pid와 tid를 64비트 값으로 반환. 상위 32비트는 pid, 하위 32비트는 tid
	evt->pid = (u32)(pid_tgid >> 32); //`evt->pid` == `(*evt).pid` : evt가 가리키는 event 구조체의 pid 필드에 현재 pid를 저장. pid_tgid >> 32로 상위 32비트(pid) 추출
	evt->tid = (u32)pid_tgid; //하위 32비트를 u32로 잘라서 evt->tid에 저장. 현재 tid를 저장
	evt->action = action; //이벤트 종류 저장

	for (int i = 0; i < CALLBACK_NAME_LEN; i++) //callback 이름 복사
		evt->callback[i] = info->name[i];

	for (int i = 0; i < PATH_LEN; i++) { // path 복사
		if (action == ACTION_ENTER || action == ACTION_LSM_HIT) //아직 파일 경로를 알 수 없는 경우 path를 0으로 채움. ACTION_ENTER, ACTION_LSM_HIT 이벤트는 파일 경로를 알 수 없음
			evt->path[i] = 0;
		else
			evt->path[i] = path[i]; // 파일 경로를 이벤트 구조체에 복사. allow/deny 이벤트에서는 실제 어떤 파일 경로가 허용/거부됐는지 Go 사용자 공간으로 전달
	}

	bpf_ringbuf_submit(evt, 0); // 예약해둔 ring buffer 공간을 실제로 이벤트로 제출. 이제 Go 사용자 공간에서 이 이벤트를 읽을 수 있음
}

static __always_inline int save_callback(const u8 name[CALLBACK_NAME_LEN]) //save_callback이라는 함수 정의
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 pid = (u32)(pid_tgid >> 32);
	u32 tid = (u32)pid_tgid;
	struct callback_info info = {}; //callback_inf0 구조체 변수를 하나 만듬. `= {}`는 구조체를 0으로 초기화. info.name 배열(u8[CALLBACK_NAME_LEN])도 0으로 초기화됨.

	copy_callback_name(info.name, name); // 전달받은 callback 이름을 info.name 배열에 복사
	bpf_map_update_elem(&callback_map, &pid, &info, BPF_ANY); 
	/*
	bpf_map_update_elem(BPF map, key, value, flags) : BPF map에 key-value 쌍을 저장.
	callback_map에 pid를 key로 info 구조체를 value로 저장. BPF_ANY는 기존에 key가 있으면 덮어쓰고 없으면 새로 추가
	*/
	bpf_map_update_elem(&callback_map, &tid, &info, BPF_ANY); //나중에 LSM hook에서 현재 실행 흐름을 tid로 먼저 찾고, 없으면 pid로 찾기 위해 pid와 tid 모두 저장
	submit_event(&info, (const u8 *)"", ACTION_ENTER); //callback에 진입했다는 이벤트를 ring buffer로 보냄. (const u8 *)""는 빈 문자열을 const u8 * 타입으로 캐스팅한 것.
	return 0; //정상 종료
}

static __always_inline int clear_callback(void) //clear_callback이라는 함수 정의. 현재 pid/tid가 callback 함수에서 빠져나와 callback_map에서 상태 삭제
{
	u64 pid_tgid = bpf_get_current_pid_tgid();
	u32 pid = (u32)(pid_tgid >> 32);
	u32 tid = (u32)pid_tgid;

	bpf_map_delete_elem(&callback_map, &pid); //bpf_map_delete_elem(BPF map 주소, key 주소)) : BPF map에서 주소에 저장된 값을 key로 찾아서 삭제. callback_map에서 pid를 key로 info 구조체를 삭제
	bpf_map_delete_elem(&callback_map, &tid); //callback_map에서 tid를 key로 info 구조체를 삭제
	return 0;
}

static __always_inline bool has_txt_suffix(const u8 path[PATH_LEN]) //has_txt_suffix라는 함수 정의. path 문자열이 ".txt"로 끝나는지 검사
{
	u8 a = 0; // 마지막에서 네 번째 문자를 저장할 변수.
	u8 b = 0; // 마지막에서 세 번째 문자를 저장할 변수.
	u8 c = 0; // 마지막에서 두 번째 문자를 저장할 변수.
	u8 d = 0; // 마지막 문자를 저장할 변수.

	for (int i = 0; i < PATH_LEN; i++) {
		u8 ch = path[i];

		if (ch == 0) //문자열 길이만큼 순회하다 문자열 끝 '\0'을 만나면 루프 종료
			break;

		a = b;
		b = c;
		c = d;
		d = ch;
	}

	return a == '.' && b == 't' && c == 'x' && d == 't';
}

SEC("uprobe/read_user_file_callback")
int trace_read_user_enter(struct pt_regs *ctx)
{
	const u8 name[CALLBACK_NAME_LEN] = "read_user_file_callback";

	return save_callback(name);
}

SEC("uretprobe/read_user_file_callback")
int trace_read_user_exit(struct pt_regs *ctx)
{
	return clear_callback();
}

SEC("uprobe/read_fixed_file_callback")
int trace_read_fixed_enter(struct pt_regs *ctx)
{
	const u8 name[CALLBACK_NAME_LEN] = "read_fixed_file_callback";

	return save_callback(name);
}

SEC("uretprobe/read_fixed_file_callback")
int trace_read_fixed_exit(struct pt_regs *ctx)
{
	return clear_callback();
}

SEC("lsm/file_open") //이 eBPF 프로그램은 LSM hook file_open에 attach됨. 커널에서 파일 열기 시 이 hook이 호출되면 이 eBPF 프로그램이 실행됨
int BPF_PROG(enforce_file_open, struct file *file) 
/*BPF_PROG(enforce_file_open, struct file *file) : BPF_PROG 매크로는 eBPF 프로그램을 정의할 때 사용.
enforce_file_open은 이 eBPF 프로그램의 이름. struct file *file은 LSM hook file_open에서 전달되는 인자. 이 인자는 열리려는 파일을 나타내는 커널 구조체 포인터
이 함수는 int를 반환. LSM hook에서 반환값의 의미는 0이면 허용, 음수 errno면 거부.
*/
{
	u64 pid_tgid;
	u32 pid;
	u32 tid;
	struct callback_info *info; //callback_map에서 pid/tid로 찾은 callback_info 구조체를 가리킬 포인터
	u8 path[PATH_LEN] = {}; //파일 경로를 담을 버퍼. `={}`는 배열 전체를 0으로 초기화한다는 뜻
	long len; //bpf_d_path() 함수의 반환값을 저장할 변수. bpf_d_path()는 파일 경로를 문자열로 변환하는 함수. 성공하면 문자열 길이, 실패하면 음수 errno 반환

	pid_tgid = bpf_get_current_pid_tgid();
	pid = (u32)(pid_tgid >> 32);
	tid = (u32)pid_tgid;
	info = bpf_map_lookup_elem(&callback_map, &tid); //bpf_map_lookup_elem(BPF map 주소, key 주소) : BPF map에서 key에 해당하는 value를 찾아서 반환. callback_map에서 tid를 key로 info 구조체를 찾음
	if (!info) //info=NULL이면 tid로 찾지 못한 경우. 이 경우 pid로 다시 찾음
		info = bpf_map_lookup_elem(&callback_map, &pid);
	if (!info) //tid와 pid 모두 callback_map에서 찾지 못한 경우. 이 경우 현재 실행 흐름이 감시 대상 callback 안에 있지 않으므로 파일 열기를 허용하고 그냥 return 0
		return 0;

	submit_event(info, (const u8 *)"", ACTION_LSM_HIT); //LSM hook에 도달했다는 이벤트를 Go 프로그램에 보낸다. 이 시점에는 아직 경로를 가져오기 전이라 path는 빈 문자열로 전달

	len = bpf_d_path(&file->f_path, (char *)path, sizeof(path));
	/*
	열려고 하는 파일의 실제 경로 문자열을 얻음. file->f_path는 struct path 구조체. &file->f_path는 struct path 구조체의 주소.
	bpf_d_path()는 struct path 구조체를 문자열로 변환. path 버퍼에 문자열을 저장하고, 성공하면 문자열 길이 반환, 실패하면 음수 errno 반환
	*/
	if (len < 0) //bpf_d_path() 실패 시, errno를 반환. 이 경우 파일 열기를 허용하고 그냥 return 0
		return 0;

	if (has_txt_suffix(path)) { //열려고 하는 파일 경로가 ".txt"로 끝나는 경우. has_txt_suffix()는 path 문자열이 ".txt"로 끝나는지 검사
		submit_event(info, path, ACTION_ALLOW);
		return 0;
	}

	submit_event(info, path, ACTION_DENY);
	return -EPERM;
}
