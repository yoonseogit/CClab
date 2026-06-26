# 개요

- ROS2 Node1 : 파일 경로를 입력받고 Topic으로 전송
- ROS2 Node2 : 같은 Topic을 구독하는 서로 다른 callback에서 파일을 `open/read`
- eBPF Uprobe : Node2의 callback 진입/종료 시점을 감지하여 현재 실행 중인 callback 정보를 저장
- eBPF LSM : `file_open` Hook에서 파일 열기 이벤트를 감지하고 `.txt` 파일만 허용
- eBPF Map : TID와 callback 정보를 저장하여 Uprobe와 LSM을 연결
- Go Loader : eBPF 프로그램을 로드하고 callback ↔ file_open 매핑 결과 및 허용/차단 이벤트를 출력

# 구조

- file_path_publisher.cpp
    - Node1
    
    file_path_publisher
    
    └─ input_callback()
            ├─ 사용자에게 파일 경로 입력 받기
            └─ /file_path 토픽으로 publish
    
- file_reader_node.cpp
    - Node2
    
    file_reader_node
    
    ├─ read_user_file_callback()
    
    │      ├─ /file_path 토픽 수신
    
    │      ├─ 수신한 파일 경로 open
    
    │      ├─ 파일 read
    
    │      └─ 내용 출력
    
    │
    
    └─ read_fixed_file_callback()
    
            ├─ /file_path 토픽 수신
    
            ├─ 고정 경로 파일 open
    
            ├─ 파일 read
    
           └─ 내용 출력
    
- monitoring.bpf.c
    - Shared Map
    
    callback_map
    
    ├─ key : TID
    └─ value : Callback 정보
    
    - Uprobe
    
    SEC("uprobe/read_user_file_callback")
    
    ├─ callback 진입 감지
    ├─ 현재 TID 획득
    └─ callback_map에 TID → read_user_file_callback 저장
    
    SEC("uprobe/read_fixed_file_callback")
    
    ├─ callback 진입 감지
    ├─ 현재 TID 획득
    └─ callback_map에 TID → read_fixed_file_callback 저장
    
    - Uretprobe
    
    SEC("uretprobe/read_user_file_callback")
    
    └─ callback 종료 시 callback_map 정보 삭제
    
    SEC("uretprobe/read_fixed_file_callback")
    
    └─ callback 종료 시 callback_map 정보 삭제
    
    - LSM
    
    SEC("lsm/file_open")
    
    ├─ file_open 이벤트 감지
    ├─ 현재 TID 획득
    ├─ callback_map 조회
    ├─ 현재 callback 확인
    ├─ 파일 경로 확인
    ├─ 확장자 검사
    │
    ├─ .txt 파일
    │      └─ return 0 (허용)
    │
    └─ .txt 파일 아님
            └─ return -EPERM (차단)
    
    - Ring Buffer Event
    
    event
    
    ├─ callback 이름
    ├─ pid
    ├─ tid
    ├─ file path
    └─ action
              ├─ ALLOW
             └─ DENY
    
- main.go
    - Go Loader
    
    main()
    
    ├─ rlimit 제거
    ├─ monitoring.bpf.o 로드
    ├─ uprobe attach
    ├─ uretprobe attach
    ├─ lsm/file_open attach
    ├─ ringbuf 이벤트 수신
    └─ 로그 출력
    
# 실행법

## 1. ROS2 노드 빌드

```bash
cd ~/01Project/01Ros2LsmGo/ros2_ws
source /opt/ros/jazzy/setup.bash
colcon build --packages-select file_test_node
source install/setup.bash
```

## 2. eBPF 모니터 빌드

```bash
cd ~/01Project/01Ros2LsmGo/monitor
make build
```

빌드가 끝나면 `ros2-lsm-monitor` 실행 파일이 생성된다.

## 3. 테스트 파일 준비

```bash
echo "allow text" > /tmp/ros2_lsm_fixed.txt
echo "allow user text" > /tmp/ros2_lsm_user.txt
echo "deny data" > /tmp/ros2_lsm_block.dat
```

## 4. ROS2 Reader 노드 실행

터미널 1:

```bash
cd ~/01Project/01Ros2LsmGo/ros2_ws
source /opt/ros/jazzy/setup.bash
source install/setup.bash
ros2 run file_test_node file_reader_node
```

## 5. eBPF 모니터 실행

터미널 2:

```bash
cd ~/01Project/01Ros2LsmGo/monitor
sudo ./ros2-lsm-monitor -bin ../ros2_ws/install/file_test_node/lib/file_test_node/file_reader_node
```

실행되면 `read_user_file_callback`, `read_fixed_file_callback`에 uprobe/uretprobe가 attach되고, `lsm/file_open` 이벤트를 기다린다.

`/file_path` 메시지가 들어오면 먼저 수신한 경로를 여는 `read_user_file_callback()`이 실행되고, 이어서 고정 경로 `/tmp/ros2_lsm_fixed.txt`를 여는 `read_fixed_file_callback()`이 실행된다.

## 6. ROS2 Publisher 노드 실행

터미널 3:

```bash
cd ~/01Project/01Ros2LsmGo/ros2_ws
source /opt/ros/jazzy/setup.bash
source install/setup.bash
ros2 run file_test_node file_path_publisher
```

`file path>` 프롬프트가 나오면 테스트할 파일 경로를 입력한다.

허용 테스트 `.txt`:

```text
/tmp/ros2_lsm_user.txt
```

차단 테스트 `.dat`:

```text
/tmp/ros2_lsm_block.dat
```

## 7. 기대 결과

`/file_path` topic을 한 번 발행할 때마다 user read 이벤트와 fixed read 이벤트가 함께 발생한다.

모니터 터미널에는 다음과 비슷한 로그가 출력된다.

```text
[ALLOW] pid=... tid=... callback=read_user_file_callback path=/tmp/ros2_lsm_user.txt
[DENY]  pid=... tid=... callback=read_user_file_callback path=/tmp/ros2_lsm_block.dat
[ALLOW] pid=... tid=... callback=read_fixed_file_callback path=/tmp/ros2_lsm_fixed.txt
```

ROS2 노드 터미널에서는 `.txt` 파일은 open/read가 성공하고, `.dat` 파일은 LSM에서 `-EPERM`으로 차단되어 open 실패 로그가 출력된다.
