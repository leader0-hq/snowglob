// The only code of ours in a confined process. Freestanding, linked at a fixed address above all guest addresses.
// fds on entry: 3 frames (memfd), 4 control pages (memfd), 5 command pages (memfd), 6 socket to the kernel process.
//
// Several threads: a lane per CPU runs guest code. Which guest thread, our kernel decides at every stop. A lane may make two system calls: rt_sigreturn and STOP, which the host kernel
// turns into a message to our kernel and which blocks until it answers. `helper` changes mappings. Its commands come
// from a page this process can only read, it keeps everything in registers, and its filter is its own.
#define _GNU_SOURCE
#include <asm/prctl.h>
#include <asm/unistd.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <ucontext.h>
#include "abi.h"

static inline long sc6(long n,long a,long b,long c,long d,long e,long f){register long r10 asm("r10")=d,r8 asm("r8")=e,r9 asm("r9")=f;long r;asm volatile("syscall":"=a"(r):"a"(n),"D"(a),"S"(b),"d"(c),"r"(r10),"r"(r8),"r"(r9):"rcx","r11","memory");return r;}
#define sc(n,a,b,c,d) sc6(n,(long)(a),(long)(b),(long)(c),(long)(d),0,0)
// What only the program that runs calls. In the builds for tests nobody does, and that is no mistake there.
#if defined(SNOWGLOB_PROBE)||defined(SNOWGLOB_MEMSET_PROBE)
#define ONLY_REAL __attribute__((unused))
#else
#define ONLY_REAL
#endif
#define DIE(n) sc(__NR_exit_group,n,0,0,0)
struct ksa{void*h;unsigned long flags;void*rest;unsigned long mask;};
#define CTL ((struct ctl*)CTL_VA)
#define CTL_OF(i) ((struct ctl*)(CTL_VA+(long)(i)*CTL_SIZE))

void*memset(void*d,int c,unsigned long n){void*r=d;asm volatile("rep stosb":"+D"(d),"+c"(n):"a"(c):"memory");
#ifdef SNOWGLOB_MEMSET_CONTROL
(void)r;return d;
#else
return r;
#endif
}
void*memcpy(void*d,const void*s,unsigned long n){void*r=d;asm volatile("rep movsb":"+D"(d),"+S"(s),"+c"(n)::"memory");return r;}

#include "enter.h"
#include "pool.h"
static void handler(int sig,siginfo_t*i,void*c){
  // Each lane has its signal stack in its own control pages.
  ucontext_t*u=c;struct ctl*k=(struct ctl*)((unsigned long)__builtin_frame_address(0)&-(long)CTL_SIZE);unsigned long b;
  int code=i->si_code;ucontext_t*out=0;
  if(sig==SIGSYS&&i->si_arch!=AUDIT_ARCH_X86_64){
    // A 32-bit call (`int $0x80`, or one made in a 32-bit code segment). Our kernel has none, as Linux built without
    // IA32_EMULATION has none: there the gate of vector 0x80 is missing, and the instruction faults before any call is made
    // (arch/x86/kernel/idt.c, `ia32_idt`), with the error code of that vector, 0x80*8+2, at the instruction. Taken as a call
    // of ours, its number and arguments would be read from the registers of the 64-bit calls, and a wrong call made.
    greg_t*g=u->uc_mcontext.gregs;g[REG_RIP]-=2;g[REG_TRAPNO]=13;g[REG_ERR]=0x80*8+2;sig=SIGSEGV;code=0x80/*SI_KERNEL*/;
  }else if((sig==SIGSEGV||sig==SIGBUS)&&k->in_pool){
    // Another lane made our kernel take the pool away while this one was at work in it. Give up: our kernel answers the call,
    // and we return through the frame of the call, not through this one.
    k->in_pool=0;u=out=(void*)k->call;sig=SIGSYS;code=k->call_code;
  }else if(sig==SIGSYS&&k->pool&&i->si_arch==AUDIT_ARCH_X86_64){
    k->call=(unsigned long)u;k->call_code=code;k->in_pool=1;asm volatile("":::"memory");
    int d=pool_call(u->uc_mcontext.gregs,k->pool);
    asm volatile("":::"memory");k->in_pool=0;
    if(d){k->served++;return;}
  }
  k->sig=sig;k->code=code;k->uc=(unsigned long)u;k->addr=(unsigned long)i->si_addr;
  if(k->fsgsbase){asm volatile("rdfsbase %0":"=r"(b));k->fs=b;asm volatile("rdgsbase %0":"=r"(b));k->gs=b;}
  stop(0,0,++k->stops);
  asm volatile("wrfsbase %0"::"r"(k->fs));asm volatile("wrgsbase %0"::"r"(k->gs));
  if(out)asm volatile("mov %0,%%rsp\n jmp restorer"::"r"(out));
}
// Our kernel waits for messages from us: say so when none will come. {id, -1, pid}
static long the_id;
static __attribute__((noreturn)) void give_up(void){long m[3]={the_id,-1,sc(__NR_getpid,0,0,0,0)};sc6(__NR_sendto,6,(long)m,sizeof m,MSG_NOSIGNAL,0,0);DIE(30);__builtin_unreachable();}
// Two descriptors: one for what `what` stops at, and the bell of it.
static void sendfds(int what,int fd,int bell){
  long msg[3]={the_id,what,sc(__NR_getpid,0,0,0,0)};char c[CMSG_SPACE(8)] __attribute__((aligned(8)));
  struct iovec i={msg,sizeof msg};struct msghdr m;memset(&m,0,sizeof m);m.msg_iov=&i;m.msg_iovlen=1;m.msg_control=c;m.msg_controllen=sizeof c;
  struct cmsghdr*h=(void*)c;h->cmsg_level=SOL_SOCKET;h->cmsg_type=SCM_RIGHTS;h->cmsg_len=CMSG_LEN(8);((int*)CMSG_DATA(h))[0]=fd;((int*)CMSG_DATA(h))[1]=bell;
  if(sc(__NR_sendmsg,6,&m,0,0)<0)DIE(20);
  sc(__NR_close,fd,0,0,0);sc(__NR_close,bell,0,0,0);
}
// How our kernel interrupts a lane, or ends the process: it writes to a pipe, and the host sends us the signal. So it needs no call that
// names a process, and has none. The signal comes for each write, also when the pipe is full (Linux 5.14; `snowglob check` tries it).
// The end for reading stays open here. The guest can make no call that uses it. That of the bell which ends the process is in the table of
// every thread (`child`), so when nobody has it any more, all threads have ended, and the memory they shared is gone (procs.rs, `gone`).
static int bell(int type,int id,int sig){
  int p[2];struct{int type,id;}owner={type,id};
  if(sc(__NR_pipe2,p,O_NONBLOCK,0,0))give_up();
  sc(__NR_fcntl,p[1],1031/*F_SETPIPE_SZ*/,4096,0);
  if(sc(__NR_fcntl,p[0],10/*F_SETSIG*/,sig,0)||sc(__NR_fcntl,p[0],15/*F_SETOWN_EX*/,&owner,0)||sc(__NR_fcntl,p[0],F_SETFL,O_NONBLOCK|O_ASYNC,0))give_up();
  return p[1];
}
// The bell that ends this process, made before any other thread is there.
static int the_end;
#include "calls.h"
static volatile int lanes_sent;
// What every lane does before it can run guest code; it ends in its first stop.
static __attribute__((noreturn)) void lane_main(int i,int lanes){
  struct ctl*k=CTL_OF(i);k->pid=sc(__NR_getpid,0,0,0,0);k->tid=sc(__NR_gettid,0,0,0,0);
  stack_t ss={.ss_sp=(void*)((long)k+4096),.ss_flags=0,.ss_size=CTL_SIZE-4096};sc(__NR_sigaltstack,&ss,0,0,0);
  unsigned long none=0;sc(__NR_rt_sigprocmask,2,&none,0,8);
  int b=bell(0/*F_OWNER_TID*/,k->tid,SIGURG),l=listener(NR_STOP,NR_STOP);if(l<0)give_up();
  sendfds(i?1+i:0,l,b);__sync_fetch_and_add(&lanes_sent,1);
  // A lane has a descriptor table of its own, and keeps nothing in it that is of use: not the memory of the tenant's guests (3), which
  // only the helper maps, nor the link. So a gap in the filter below would still give a guest no descriptor to map others' memory with.
  sc(__NR_close,3,0,0,0);sc(__NR_close,6,0,0,0);sc(__NR_close,the_end,0,0,0);
  if(!i){while(lanes_sent<lanes)sc(__NR_sched_yield,0,0,0,0);
    // Everything of the host's that is still mapped: vvar, vdso, the first stack. Splitting vvar is refused, so all at once.
    if(sc(__NR_munmap,CMD_VA+CMD_SIZE,0x7ffffffff000-(CMD_VA+CMD_SIZE),0,0))DIE(17);
    if(sc(__NR_munmap,0x10000,0x700000000000-0x10000,0,0))DIE(18);}
  if(k->no_tsc)sc(__NR_prctl,PR_SET_TSC,PR_TSC_SIGSEGV,0,0);
  if(k->no_cpuid)sc(__NR_arch_prctl,ARCH_SET_CPUID,0,0,0);
  k->fsgsbase=1;
  lock_guest();
  // First stop. From here on only the kernel process decides what runs.
  sc(9999,0,0,0,0);for(;;)asm volatile("ud2");
}
static int the_lanes,the_parent;
__attribute__((used)) void lane_entry(int i){lane_main(i,the_lanes);}
// A new thread of this process: `lane` >= 1 is a lane, 0 the helper. It gets a copy of our descriptors, not a share in them (no CLONE_FILES).
static void thread(int lane,char*top){
  long fl=CLONE_VM|CLONE_FS|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM,r;
  register long r10 asm("r10")=0,r8 asm("r8")=0,r12 asm("r12")=lane;
  asm volatile("syscall\n test %%rax,%%rax\n jnz 1f\n test %%r12,%%r12\n jz 2f\n mov %%r12,%%rdi\n call lane_entry\n hlt\n2: call helper_entry\n hlt\n1:":"=a"(r):"a"(__NR_clone),"D"(fl),"S"(top),"d"(0),"r"(r10),"r"(r8),"r"(r12):"rcx","r11","memory");
  if(r<0)give_up();
}
// If the host runs out of memory, Linux ends the process with the highest score first: one with a guest in it, not the server.
// A worker can't say so itself: it is not dumpable, and then its files in /proc are root's. So the zygote says it once for itself and all it
// will start, before the fence, behind which nobody writes to a file. It is the smallest of them, so it goes last. Without /proc everything
// stays as it was. One of several tenants (`front.rs`) has 500 with all its processes: then the largest of them all is the one to go, which
// is the kernel of the tenant that uses the most. Ending guests' processes first would go through all tenants, and gives back no memory by itself.
static ONLY_REAL void oom_first(void){
  char was[8];
  long f=sc(__NR_open,(long)"/proc/self/oom_score_adj",2/*O_RDWR*/,0,0);
  if(f<0)return;
  long n=sc(__NR_read,f,(long)was,sizeof was,0);
  if(n>0&&(n<4||was[0]=='-'))sc(__NR_write,f,(long)"1000",4,0);
  sc(__NR_close,f,0,0,0);
}
static ONLY_REAL __attribute__((noreturn)) void child(int slot,int lanes){
  for(int i=0;i<3;i++)sc(__NR_close,i,0,0,0);
  if(sc6(__NR_mmap,CTL_VA,LANES*CTL_SIZE,3,MAP_SHARED|MAP_FIXED,4,(long)slot*LANES*CTL_SIZE)!=CTL_VA)give_up();
  if(sc6(__NR_mmap,CMD_VA,CMD_SIZE,1,MAP_SHARED|MAP_FIXED,5,(long)slot*CMD_SIZE)!=CMD_VA)give_up();
  sc(__NR_close,4,0,0,0);sc(__NR_close,5,0,0,0);
  // no_new_privs and non-dumpable are inherited from the zygote's wall(); only the parent-death signal is cleared by the
  // clone, so it alone is (re)set here, and checked. It must stay after the clone, with the getppid recheck below.
  if(sc(__NR_prctl,PR_SET_PDEATHSIG,SIGKILL,0,0))give_up();
  // It may have died before we asked, and then no signal comes: we would spin for ever.
  // And should the host have answered the clone with 0 where there is no new process, this is the parent of all itself, and ends here.
#ifndef SNOWGLOB_ANY_PARENT
  if(sc(__NR_getppid,0,0,0,0)!=the_parent)DIE(31);
#endif
  // Only a missing page of the pool may interrupt the handler, and only while it answers a call.
  struct ksa a={handler,SA_SIGINFO|SA_ONSTACK|0x04000000,restorer,~0ul},y=a;y.mask&=~(1ul<<(SIGSEGV-1)|1ul<<(SIGBUS-1));
  int sigs[]={SIGSYS,SIGSEGV,SIGBUS,SIGILL,SIGFPE,SIGTRAP,SIGURG};
  for(int i=0;i<7;i++)if(sc(__NR_rt_sigaction,sigs[i],sigs[i]==SIGSYS?&y:&a,0,8))give_up();
  static char stacks[LANES][4096] __attribute__((aligned(16)));
  the_lanes=lanes;
  // Here and not in the helper: each thread gets a copy of the end for reading. Were it the helper's alone, its end would look like that of
  // the whole process, and our kernel would give our place to another machine while a lane may still run.
  the_end=bell(1/*F_OWNER_PID*/,sc(__NR_getpid,0,0,0,0),SIGKILL);
  for(int i=0;i<lanes;i++)thread(i,stacks[i]+sizeof stacks[i]-64);
  while(!*(volatile int*)&CTL->helper_ready)sc(__NR_sched_yield,0,0,0,0);
  lane_main(0,lanes);
}
__attribute__((used)) void helper_entry(void){helper_main();}

// The second lock, besides seccomp: applied once in the zygote before the first clone and inherited by every worker
// process and thread. It strips every capability and, through a no-rule Landlock ruleset, makes the confined processes
// unable to open any file by path, reach the network, connect to an *abstract* unix socket, or signal anything outside
// their own Landlock domain. What Landlock does NOT cover, and so this lock does not stop on its own, is a PATHNAME unix
// connect, io_uring_setup, or unshare of a namespace — the guest seccomp filter (the first lock, which admits only the
// guest's own calls) is what denies those; see the SNOWGLOB_PROBE build, which checks exactly where the boundary lies. A
// worker opens no file by path (it maps only memfds it was handed) and makes no new socket, so no-rule Landlock costs
// it nothing, and the two locks together, not Landlock alone, are what a worker cannot get past.
// Landlock syscall numbers and prctl/securebits constants, in case the build host's headers predate them.
#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif
#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP 24
#endif
#ifndef PR_SET_SECUREBITS
#define PR_SET_SECUREBITS 28
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif
#ifndef ENOSYS
#define ENOSYS 38
#endif
#ifndef EOPNOTSUPP
#define EOPNOTSUPP 95
#endif
// The zygote's first word to the kernel, before any worker: this marker, then the Landlock level it reached (the ABI
// number, or 0 for a host that has no Landlock). procs.rs reads it and refuses level 0 unless the operator allowed it.
// Must match HELLO in crates/flurry/src/procs.rs.
#define SNOWGLOB_HELLO 0x6d6f74656c6f636bULL
struct landlock_ruleset_attr{unsigned long long fs,net,scope;};
struct cap_hdr{unsigned int version;int pid;};
struct cap_data{unsigned int eff,prm,inh;};
static void drop_caps(void){
  // Bounding set first, while we might still hold CAP_SETPCAP (an unprivileged worker holds none, so these just fail).
  for(int i=0;i<64;i++)sc(__NR_prctl,PR_CAPBSET_DROP,i,0,0);
  // No regaining privilege through a setuid file (we never execve) or the ambient set; locked. Best effort.
  sc(__NR_prctl,PR_SET_SECUREBITS,0xcf,0,0);
  sc6(__NR_prctl,PR_CAP_AMBIENT,PR_CAP_AMBIENT_CLEAR_ALL,0,0,0,0);
  // Clear effective, permitted and inheritable. The kernel always allows that, but a filter around us may not: that of a systemd
  // service without @privileged calls. Then it is no harm only if there is nothing to clear, which we look up.
  struct cap_hdr h={0x20080522u,0};struct cap_data d[2]={{0,0,0},{0,0,0}},has[2]={{~0u,~0u,~0u},{~0u,~0u,~0u}};
  if(sc(__NR_capset,(long)&h,(long)d,0,0)){
    if(sc(__NR_capget,(long)&h,(long)has,0,0))DIE(32);
    if(has[0].eff|has[0].prm|has[0].inh|has[1].eff|has[1].prm|has[1].inh)DIE(32);
  }
}
// Applies the second lock and returns the Landlock level reached: the ABI number (>=1) with a ruleset in force, or 0 on
// a host that genuinely has no Landlock. It never returns past an *unexpected* answer: only ENOSYS (no such syscall) and
// EOPNOTSUPP (Landlock built out or disabled) mean "no Landlock". Anything else — EPERM from a seccomp filter around us,
// ENOMEM, EINVAL — is a surprise we do not run past, because "the server has already checked" is another process at
// another moment, and a filter that answers EPERM here would otherwise leave the worker unlocked.
static ONLY_REAL int wall(void){
  // no_new_privs must hold before any seccomp filter installs. As uid 0 the worker still has CAP_SYS_ADMIN here, so the
  // kernel would let the guest filter install even without it, and a setuid or file-capability execve inside the guest
  // could then gain privileges the design means to deny. It is inherited across the clone, so setting it once in the
  // zygote covers every worker. Checked: a filter that answered it with an error would otherwise leave the whole tree
  // able to gain privileges while still looking sandboxed.
  if(sc(__NR_prctl,PR_SET_NO_NEW_PRIVS,1,0,0))DIE(37);
  // Non-dumpable so that no other process of the same uid (another tenant's kernel process included) can ptrace a worker
  // or read its /proc/pid/mem. Also inherited across the clone.
  if(sc(__NR_prctl,PR_SET_DUMPABLE,0,0,0))DIE(38);
  drop_caps();
#ifdef SNOWGLOB_NOWALL
  return -1;                                // test control build: NNP and caps only, no Landlock, probe reaches out
#else
  long abi=sc(__NR_landlock_create_ruleset,0,0,1,0);
  if(abi<0){
    if(abi==-ENOSYS||abi==-EOPNOTSUPP)return 0;
    DIE(35);                                // an unexpected answer to the version probe (a filter, ENOMEM, ...)
  }
  struct landlock_ruleset_attr a={0,0,0};unsigned long sz;
  a.fs = abi>=5 ? 0xffffull : abi>=3 ? 0x7fffull : abi>=2 ? 0x3fffull : 0x1fffull; // up to IOCTL_DEV / TRUNCATE / REFER
  if(abi>=6){a.net=3;a.scope=3;sz=24;}      // + TCP bind/connect, + abstract-unix and signal scopes
  else if(abi>=4){a.net=3;sz=16;}           // + TCP bind/connect
  else sz=8;                                // files only
  long rs=sc(__NR_landlock_create_ruleset,(long)&a,sz,0,0);
  if(rs<0)DIE(33);
  if(sc(__NR_landlock_restrict_self,rs,0,0,0))DIE(34);
  sc(__NR_close,rs,0,0,0);
  return (int)abi;
#endif
}

// The third lock: what the zygote and the processes it starts ask of the host, and nothing else. The server confines itself only after it
// has started the zygote, and its own filter ends a process, which the guest's calls would run into. So this one is made here, and
// everything it doesn't know gets SIGSYS, as the guest's calls do anyway: for what is allowed below, the filter of the thread that runs
// a guest says TRAP again, and the stricter answer counts. In the zygote nobody waits for that signal, so it ends.
// What it doesn't see: whom F_SETOWN_EX names, since that lies in memory.
#define THREAD_FLAGS (CLONE_VM|CLONE_FS|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM)
static ONLY_REAL void fence(void){
  #define YES(n) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,n,0,1),RET(SECCOMP_RET_ALLOW)
  #define LOW(i) BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[i]))
  // If the call is `n`, the `len` instructions behind decide.
  #define WHEN(n,len) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,n,0,len)
  #define NO RET(SECCOMP_RET_TRAP)
  struct sock_filter f[]={
    LD(arch),EQ(AUDIT_ARCH_X86_64,1),NO,LD(nr),
    // The most frequent ones first: every stop of a guest comes by here.
    YES(NR_STOP),YES(__NR_rt_sigreturn),YES(NR_HELP),YES(NR_FAIL),
    // Changing mappings: of the descriptors that everybody here has.
    WHEN(__NR_mmap,8),LOW(4),BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,3,0,5),BPF_JUMP(BPF_JMP|BPF_JGT|BPF_K,5,4,0),
      LOW(3),EQ(MAP_SHARED|MAP_FIXED,1),BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,MAP_SHARED|MAP_FIXED|MAP_POPULATE,0,1),RET(SECCOMP_RET_ALLOW),NO,
    YES(__NR_munmap),YES(__NR_mprotect),
    // One process, or a thread. No namespaces.
    WHEN(__NR_clone,6),LOW(0),YES(SIGCHLD|CLONE_PIDFD),YES(THREAD_FLAGS),NO,
    WHEN(__NR_recvfrom,4),LOW(0),YES(6),NO,
    WHEN(__NR_sendto,4),LOW(0),YES(6),NO,
    WHEN(__NR_sendmsg,4),LOW(0),YES(6),NO,
    WHEN(__NR_pidfd_send_signal,4),LOW(1),YES(SIGKILL),NO,
    WHEN(__NR_fcntl,10),LOW(1),YES(F_SETFL),YES(10/*F_SETSIG*/),YES(15/*F_SETOWN_EX*/),YES(1031/*F_SETPIPE_SZ*/),NO,
    WHEN(__NR_prctl,6),LOW(0),YES(PR_SET_PDEATHSIG),YES(PR_SET_TSC),NO,
    WHEN(__NR_arch_prctl,4),LOW(0),YES(ARCH_SET_CPUID),NO,
    WHEN(__NR_seccomp,4),LOW(0),YES(SECCOMP_SET_MODE_FILTER),NO,
    YES(__NR_close),YES(__NR_wait4),YES(__NR_pipe2),YES(__NR_getpid),YES(__NR_gettid),YES(__NR_sched_yield),YES(__NR_rt_sigaction),
    YES(__NR_rt_sigprocmask),YES(__NR_sigaltstack),YES(__NR_exit),YES(__NR_exit_group),NO};
  if(install(f,sizeof f/sizeof*f,0))DIE(39);
  #undef NO
  #undef LOW
}
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_unshare
#define __NR_unshare 272
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifdef SNOWGLOB_MEMSET_PROBE
__attribute__((noreturn)) void cmain(void){
  char b[16];
  void*(*volatile set)(void*,int,unsigned long)=memset;
  void*r=set(b,0,sizeof b);
  DIE(r==b?0:42);__builtin_unreachable();
}
#elif defined(SNOWGLOB_PROBE)
// With -DSNOWGLOB_FENCED it has the filter of the zygote too. A call that this stops is not made, and counts as error 1000 here.
#ifdef SNOWGLOB_FENCED
static void stopped(int sig,siginfo_t*i,void*c){(void)sig;(void)i;((ucontext_t*)c)->uc_mcontext.gregs[REG_RAX]=-1000;}
#endif
// A build only for tests. In place of the fork-server loop it applies the wall and then tries, from a process that is NOT
// yet under the tight guest filter, what the wall must stop and three things it does NOT: open a host file, reach TCP,
// connect to an abstract unix socket, signal the test process (res[0..3], all gated by Landlock), then connect to a
// PATHNAME unix socket, set up an io_uring, and unshare a new user namespace (res[4..6]). Landlock's unix scope gates
// only the ABSTRACT namespace, and no Landlock right covers io_uring or unshare, so res[4..6] are *not* the wall's job:
// the guest seccomp filter (the first lock) is what denies them, and this probe documents that boundary so that a later
// widening of the guest filter is noticed. It writes seven errnos (0 = the call succeeded) to descriptor 1 and exits.
// With -DSNOWGLOB_NOWALL the wall is skipped (the control): res[0..3] then succeed, and res[4..6] match the walled build,
// which is the point — the wall changes nothing for them. The real worker inherits exactly this wall (see child()/cmain()).
__attribute__((noreturn)) void cmain(void){
  the_parent=sc(__NR_getpid,0,0,0,0);
  long parent=sc(__NR_getppid,0,0,0,0);
  wall();
#ifdef SNOWGLOB_FENCED
  struct ksa seen={stopped,SA_SIGINFO|0x04000000,restorer,0};sc(__NR_rt_sigaction,SIGSYS,&seen,0,8);
  fence();
#endif
  long res[7];
  char path[]="/etc/hostname";
  long f=sc6(__NR_openat,-100,(long)path,0,0,0,0); res[0]=f<0?-f:0; if(f>=0)sc(__NR_close,f,0,0,0);
  // socket() itself is not gated; connect() to a real TCP address is (ABI 4+).
  long s=sc(__NR_socket,2/*AF_INET*/,1/*SOCK_STREAM*/,0,0);
  struct{unsigned short fam;unsigned short port;unsigned int addr;unsigned char z[8];}in={2,0x3500/*:53*/,0x0101017f/*1.1.1.1*/,{0}};
  long c=sc6(__NR_connect,s,(long)&in,16,0,0,0); res[1]=c<0?-c:0; if(s>=0)sc(__NR_close,s,0,0,0);
  // Abstract unix connect is gated by the abstract-unix scope (ABI 6+).
  long u=sc(__NR_socket,1/*AF_UNIX*/,1,0,0);
  struct{unsigned short fam;char path[8];}un={1,{0,'m','o','t','e','p','r','b'}};
  long cu=sc6(__NR_connect,u,(long)&un,2+8,0,0,0); res[2]=cu<0?-cu:0; if(u>=0)sc(__NR_close,u,0,0,0);
  // Signalling the test process (outside the domain) is gated by the signal scope (ABI 6+). Signal 0 only probes.
  long k=sc(__NR_kill,parent,0,0,0); res[3]=k<0?-k:0;
  // A PATHNAME unix socket: Landlock does NOT gate connecting to one, so the wall leaves it open (the test listens on
  // this path). Only the guest seccomp filter stops a worker making it.
  long pu=sc(__NR_socket,1,1,0,0);
  struct{unsigned short fam;char p[20];}pn={1,"/tmp/moteprb.sock"};
  long cp=sc6(__NR_connect,pu,(long)&pn,2+18,0,0,0); res[4]=cp<0?-cp:0; if(pu>=0)sc(__NR_close,pu,0,0,0);
  // io_uring: no Landlock right covers it, so the wall leaves it open; a worker could set up a shared ring the kernel
  // services without a syscall. Only the guest filter denies it. (Host may disable io_uring; then both builds agree.)
  long par[30]; for(int i=0;i<30;i++)par[i]=0;
  long io=sc(__NR_io_uring_setup,1,(long)par,0,0); res[5]=io<0?-io:0; if(io>=0)sc(__NR_close,io,0,0,0);
  // A new user namespace: unprivileged userns creation is not a Landlock concern, so the wall leaves it open; inside it
  // the worker would hold capabilities. Only the filters deny unshare. Done last, as it changes this process.
  long un2=sc(__NR_unshare,CLONE_NEWUSER,0,0,0); res[6]=un2<0?-un2:0;
#ifdef SNOWGLOB_FENCED
  // Behind the fence there is no write(2) either: only the socket that the kernel hands the zygote.
  sc6(__NR_sendto,6,(long)res,sizeof res,0,0,0);
#else
  long w=sc6(__NR_write,1,(long)res,sizeof res,0,0,0);(void)w;
#endif
  DIE(0);__builtin_unreachable();
}
#else
__attribute__((noreturn)) void cmain(void){
  struct ksa ign={SIG_IGN,0x04000000,restorer,0};sc(__NR_rt_sigaction,SIGCHLD,&ign,0,8);
  // Should our kernel have died before this, the read below finds the socket closed.
  if(sc(__NR_prctl,PR_SET_PDEATHSIG,SIGKILL,0,0))DIE(39);
  the_parent=sc(__NR_getpid,0,0,0,0);
  oom_first();
  // The second lock, before the first worker is cloned, so every worker inherits it.
  int level=wall();
  fence();
  // Tell the kernel the level actually reached, before any worker. Its first word on this socket, so procs.rs reads it
  // once at start-up and refuses level 0 (no Landlock) unless the operator allowed it.
  long hello[2]={(long)SNOWGLOB_HELLO,level};
  if(sc6(__NR_sendto,6,(long)hello,sizeof hello,MSG_NOSIGNAL,0,0)!=sizeof hello)DIE(36);
  // The zygote runs no guest code and needs no standard streams; a worker closes the rest in child().
  for(int i=0;i<3;i++)sc(__NR_close,i,0,0,0);
  // 16 bytes: start one, and tell our kernel its number. 8 bytes: our kernel has heard nothing for a while. Is the newest
  // still there? 4 bytes: end it. We say so when it is gone. Only its parent can know that for sure: a number may name somebody else by
  // now, a child cannot. Once it is gone, all it has sent lies before our answer.
  long c=-1;int fd=-1;
  for(;;){long q[2];long r=sc6(__NR_recvfrom,6,(long)q,16,0,0,0);
    if(r==4&&c>0)sc(__NR_pidfd_send_signal,fd,SIGKILL,0,0);
    if(r==8||r==4){if(c>0&&sc(__NR_wait4,c,0,r==8/*WNOHANG*/,0)!=0)c=-1;if(r==4||(c<0&&fd>=0)){long m[3]={the_id,-1,0};sc6(__NR_sendto,6,(long)m,sizeof m,MSG_NOSIGNAL,0,0);if(fd>=0)sc(__NR_close,fd,0,0,0);fd=-1;}continue;}
    if(r!=16)DIE(0);
    // Our kernel may be somebody else's by now: no more lanes than there are stacks, and no place behind the pages.
    // The place is the lower half; above it is the number of the attempt.
    if(q[1]<1||q[1]>LANES||(unsigned)q[0]>=PLACES)DIE(40);
    // Closed before the next one starts, which would get a copy.
    if(fd>=0)sc(__NR_close,fd,0,0,0);
    fd=-1;the_id=q[0];c=sc(__NR_clone,SIGCHLD|CLONE_PIDFD,0,&fd,0);if(c==0)child((int)q[0],q[1]);
    if(c<0){long m[3]={q[0],-1,0};sc6(__NR_sendto,6,(long)m,sizeof m,MSG_NOSIGNAL,0,0);}else{long m[3]={q[0],-2,c};if(sc6(__NR_sendto,6,(long)m,sizeof m,MSG_NOSIGNAL,0,0)!=sizeof m)DIE(20);}}
}
#endif
__attribute__((visibility("hidden"),aligned(16))) char stack[16384];
asm(".globl _start\n_start: lea stack+16384(%rip),%rsp\n call cmain\n");
