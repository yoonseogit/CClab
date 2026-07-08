Project 전체
└── 연구 주제별 분리
    └── 연구 내부에서 ROS2 대상 코드와 eBPF 보안 코드 분리

Projects/
├── research1_ros2_callback_security/
│   ├── ros2_ws/
│   │   └── src/
│   ├── ebpf_security/
│   ├── experiments/
│   ├── docs/
│   └── README.md
│
├── research2_other_topic/
│   ├── ros2_ws/
│   ├── ebpf_security/
│   ├── experiments/
│   └── README.md
│
└── shared/
    ├── scripts/
    └── notes/


Projects/
└── ros2_callback_security/
    ├── ros2_ws/              # ROS2 노드/패키지
    │   └── src/
    │       ├── file_reader_pkg/
    │       ├── cmd_vel_demo_pkg/
    │       └── malicious_pkg/
    │
    ├── ebpf_security/         # eBPF C 코드 + Go loader
    │   ├── monitoring.bpf.c
    │   ├── loader.go
    │   ├── go.mod
    │   └── Makefile
    │
    ├── experiments/           # 실행 스크립트/결과 로그
    │   ├── run_ros.sh
    │   ├── run_ebpf.sh
    │   └── results/
    │
    ├── paper/                 # 논문 초안/그림/표
    │   ├── figures/
    │   └── draft.md
    │
    └── README.md