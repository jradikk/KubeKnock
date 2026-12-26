// SPDX-License-Identifier: MIT OR GPL-2.0-only
// Remembers which process opened a flow. The kernel calls these programs in the
// context of that process, just before its first packet leaves the socket and thus
// before the packet reaches our queue. They only observe.
#include <stdbool.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2
#define AF_INET6 10
#define TCP 6
#define UDP 17
#define MAX_LEVEL 8 // of nested PID namespaces

// Only the fields that are needed. The loader finds their real place.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct ns_common { unsigned int inum; };
struct net { struct ns_common ns; };
struct pid_namespace { struct ns_common ns; };
struct upid { int nr; struct pid_namespace *ns; };
struct pid { unsigned int level; struct upid numbers[1]; };
struct in6_addr { union { __u8 u6_addr8[16]; __be32 u6_addr32[4]; } in6_u; };
typedef struct { struct net *net; } possible_net_t;
struct sock_common {
	__be32 skc_daddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	possible_net_t skc_net;
	struct in6_addr skc_v6_daddr;
};
struct sock { struct sock_common __sk_common; };
struct super_block { __u32 s_dev; };
struct inode { unsigned long i_ino; struct super_block *i_sb; };
struct file { struct inode *f_inode; };
struct mm_struct { struct file *exe_file; };
struct task_struct { struct task_struct *group_leader; struct pid *thread_pid; struct mm_struct *mm; __u64 start_boottime; };
#pragma clang attribute pop

struct flow {
	__u32 netns;
	__be32 daddr[4]; // zero for UDP, whose socket can send to many
	__u16 sport;
	__be16 dport;
	__u8 protocol;
	__u8 pad[3];
};

struct process {
	__u64 start; // of the process, since boot
	__u64 inode; // of the executable
	__u32 device;
	__u32 pid; // as the agent sees it
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct flow);
	__type(value, struct process);
} kk_flows SEC(".maps");

const volatile __u32 agent_pidns = 0;

static __always_inline void remember(struct sock *sk, __u8 protocol)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct process p = {};
	struct flow f = {};
	struct file *exe = BPF_CORE_READ(task, mm, exe_file);
	struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);

	if (!exe) // the kernel itself
		return;
	f.protocol = protocol;
	f.netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	f.sport = BPF_CORE_READ(sk, __sk_common.skc_num);
	if (protocol == TCP) {
		f.dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
		if (BPF_CORE_READ(sk, __sk_common.skc_family) == AF_INET6) {
			BPF_CORE_READ_INTO(&f.daddr, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr32);
		} else {
			f.daddr[2] = bpf_htonl(0xffff);
			f.daddr[3] = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		}
	}
	p.start = BPF_CORE_READ(task, group_leader, start_boottime);
	p.inode = BPF_CORE_READ(exe, f_inode, i_ino);
	p.device = BPF_CORE_READ(exe, f_inode, i_sb, s_dev);
	int levels = BPF_CORE_READ(pid, level);
	for (int i = 0; i <= MAX_LEVEL && i <= levels; i++) {
		struct upid *u = (void *)pid + bpf_core_field_offset(struct pid, numbers) + i * bpf_core_type_size(struct upid);
		if (BPF_CORE_READ(u, ns, ns.inum) == agent_pidns)
			p.pid = BPF_CORE_READ(u, nr);
	}
	if (p.pid)
		bpf_map_update_elem(&kk_flows, &f, &p, BPF_ANY);
}

SEC("fentry/tcp_connect")
int BPF_PROG(kk_tcp, struct sock *sk) { remember(sk, TCP); return 0; }

SEC("fentry/udp_sendmsg")
int BPF_PROG(kk_udp4, struct sock *sk) { remember(sk, UDP); return 0; }

SEC("fentry/udpv6_sendmsg")
int BPF_PROG(kk_udp6, struct sock *sk) { remember(sk, UDP); return 0; }

char LICENSE[] SEC("license") = "Dual MIT/GPL";
