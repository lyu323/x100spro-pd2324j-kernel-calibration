#ifndef TARGET_X100S_17_3_5_8_H
#define TARGET_X100S_17_3_5_8_H

#define TARGET_PROFILE "6.1.172"
#define TARGET_BUILD_TAG "x100s-17.3.5.8"
#define TIMER_BURST 512

#define SYM_UHID_WORKER        0xffffffc008c5a92cULL
#define SYM_INJECT_EVENT       0xffffffc008afc14cULL
#define SYM_SELINUX_STATE      0xffffffc00a4c3820ULL
#define SYM_INIT_CRED          0xffffffc00a162330ULL
#define SYM_PER_CPU_OFFSET     0xffffffc00a13b638ULL
#define SYM_RUNQUEUES          0xffffffc00a111e40ULL
#define SYM_INPUT_DEV_LIST     0xffffffc00a2dcc50ULL
#define SYM_INIT_TASK          0xffffffc00a14fa00ULL
#define SYM_ROOT_USER          0xffffffc00a161008ULL
#define SYM_INIT_USER_NS       0xffffffc00a160d70ULL
#define SYM_INIT_UCOUNTS       0xffffffc00a1628b8ULL
#define SYM_TP_SYS_EXIT        0xffffffc00a334a40ULL
#define SYM_PANIC_ON_WARN      0xffffffc00a13ac0cULL
#define SYM_SYSCTL_BOOTID      0xffffffc00a4e4e50ULL

#define IDEV_EVBIT              0x028U
#define IDEV_SWBIT              0x0c8U
#define IDEV_SW                 0x1d0U
#define IDEV_EVENT              0x1f0U
#define IDEV_GRAB               0x1f8U
#define IDEV_EVENT_LOCK         0x200U
#define IDEV_NUM_VALS           0x5f8U
#define IDEV_MAX_VALS           0x5fcU
#define IDEV_VALS               0x600U
#define IDEV_ABSBIT             0x098U
#define IDEV_ABSINFO            0x158U
#define IDEV_HLIST              0x5d8U
#define IDEV_INHIBITED          0x628U
#define IH_OPEN                 0x008U
#define IH_DEV                  0x018U
#define IH_HANDLER              0x020U
#define IHANDLER_EVENT          0x008U
#define IHANDLER_EVENTS         0x010U
#define UHID_INPUT_BUF          0x050U
#define UHID_INPUT_DATA         0x056U
#define UHID_WAITQ              0x1170U
#define UHID_OUTQ               0x1190U
#define UHID_WORKER             0x2400U
#define UHID_DEV_REQ            9272ULL
#define UHID_DEV_ALLOC          16384ULL
#define CRED_UID                0x004U
#define CRED_EUID               0x014U
#define CRED_FSUID              0x01cU
#define CRED_CAP_PERMITTED      0x030U
#define CRED_CAP_EFFECTIVE      0x038U
#define CRED_CAP_BSET           0x040U
#define CRED_SECURITY           0x078U
#define TS_REAL_CRED            0x830U
#define TS_CRED                 0x838U
#define TS_COMM                 0x848U
#define TP_FUNCS                0x040U
#define TI_FLAGS                0x000U
#define TI_CPU                  0x028U

#define TIMER_SITE_STATIC       0xffffffc0081a1758ULL
#define TIMER_SITE_LOW21        0x1a1758ULL
#define TIMER_ALLOC             0x108ULL
#define CRED_SITE_LOW21         0xe9998ULL
#define CRED_SITE_STATIC        0xffffffc0080e9998ULL
#define TASK_SITE_LOW21         0xada90ULL
#define TASK_ALLOC_BYTES        0x1500ULL
#define TASK_ALLOC_MAX          0x1780ULL

#define KCFI_HANDLE_EVENTS      0xbc3223e1U
#define KCFI_HANDLER_EVENT      0xc9803d90U
#define KCFI_INJECT_EVENT       0xf756b983U

#define TARGET_BOUNDS
#define TARGET_BOUNDS_LO        0xffffffc00a130000ULL
#define TARGET_BOUNDS_HI        0xffffffc00a5158c8ULL

#endif
