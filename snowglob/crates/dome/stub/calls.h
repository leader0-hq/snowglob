// Who makes the host calls that change mappings: this thread. See src/calls.rs.
// The helper: no stack, no writable memory. rbx = command page, r14 = how often it has stopped (see enter.h).
// It says itself that it is ready, once it has left its first stack: that lies where guests' threads can write, which run only after that.
__attribute__((visibility("hidden"))) void helper(void);
#define READY_AT 64
_Static_assert(offsetof(struct ctl,helper_ready)==READY_AT,"helper_ready");
asm("helper:\n xor %esp,%esp\n mov $(" STR(CTL_VA) "+" STR(READY_AT) "),%rbx\n movl $1,(%rbx)\n mov $" STR(CMD_VA) ",%rbx\n"
    "1: inc %r14\n mov %r14,%rdx\n mov $" STR(NR_HELP) ",%eax\n syscall\n"          // blocks until there is a batch
    " cmp $-38,%rax\n je 4f\n"                          // nobody listens any more
    " mov (%rbx),%r12\n lea 64(%rbx),%r13\n"             // count, first op
    " cmp $((" STR(CMD_SIZE) "-64)/64),%r12\n ja 4f\n"  // more than the page holds
    "2: test %r12,%r12\n jz 1b\n"
    " mov (%r13),%rax\n mov 8(%r13),%rdi\n mov 16(%r13),%rsi\n mov 24(%r13),%rdx\n mov 32(%r13),%r10\n mov 40(%r13),%r8\n mov 48(%r13),%r9\n"
    " syscall\n cmp $-4095,%rax\n jae 3f\n add $64,%r13\n dec %r12\n jmp 2b\n"
    "3: mov %rax,%rdi\n mov %r12,%rsi\n inc %r14\n mov %r14,%rdx\n mov $" STR(NR_FAIL) ",%eax\n syscall\n jmp 1b\n"
    "4: mov $-1,%eax\n syscall\n ud2\n");                 // the filter ends the process for this

static __attribute__((noreturn)) void helper_main(int slot){
  int l=listener(NR_HELP,NR_FAIL);if(l<0)give_up();
  // No signal is for this thread, and to handle one it would need a stack.
  unsigned long all=~0ul;sc(__NR_rt_sigprocmask,SIG_SETMASK,&all,0,8);
  // Only this thread keeps the frames (fd 3). The link is of no use any more.
  sendfds(1,l,the_end);sc(__NR_close,6,0,0,0);
  // Three calls that change mappings, only below VA_LIMIT, where our code begins; mmap only of frames (fd 3), shared, at a
  // fixed place. Anything else ends the process before it runs. `src/native.rs` makes these calls and has a test for each line.
  #define ARG(i,high) BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[i])+4*(high))
  #define IF(op,k,yes,no) BPF_JUMP(BPF_JMP|op|BPF_K,k,yes,no)
  #define PLUS BPF_STMT(BPF_ALU|BPF_ADD|BPF_X,0)
  #define TO_X BPF_STMT(BPF_MISC|BPF_TAX,0)
  enum{PROT=39,OK=43,NO=44};
  struct sock_filter f[]={
    /* 0*/LD(arch),IF(BPF_JEQ,AUDIT_ARCH_X86_64,0,NO-2),
    /* 2*/LD(nr),IF(BPF_JEQ,NR_HELP,OK-4,0),IF(BPF_JEQ,NR_FAIL,OK-5,0),
    /* 5*/ARG(0,1),IF(BPF_JGE,VA_LIMIT>>32,NO-7,0),ARG(1,1),IF(BPF_JGT,VA_LIMIT>>32,NO-9,0),
    // The end, in 64 bits: the lower halves, whether they carry, the upper halves with that.
    /* 9*/ARG(0,0),TO_X,ARG(1,0),PLUS,BPF_STMT(BPF_ST,0),BPF_JUMP(BPF_JMP|BPF_JGE|BPF_X,0,2,0),
    /*15*/BPF_STMT(BPF_LD|BPF_IMM,1),BPF_STMT(BPF_JMP|BPF_JA,1),BPF_STMT(BPF_LD|BPF_IMM,0),
    /*18*/TO_X,ARG(0,1),PLUS,TO_X,ARG(1,1),PLUS,
    /*24*/IF(BPF_JGT,VA_LIMIT>>32,NO-25,0),IF(BPF_JEQ,VA_LIMIT>>32,0,2),
    /*26*/BPF_STMT(BPF_LD|BPF_MEM,0),IF(BPF_JEQ,0,0,NO-28),
    /*28*/LD(nr),IF(BPF_JEQ,__NR_munmap,OK-30,0),IF(BPF_JEQ,__NR_mprotect,PROT-31,0),IF(BPF_JEQ,__NR_mmap,0,NO-32),
    /*32*/ARG(3,1),IF(BPF_JEQ,0,0,NO-34),ARG(3,0),IF(BPF_JEQ,MAP_SHARED|MAP_FIXED,1,0),IF(BPF_JEQ,MAP_SHARED|MAP_FIXED|MAP_POPULATE,0,NO-37),
    /*37*/ARG(4,0),IF(BPF_JEQ,3,0,NO-39),
    /*39*/ARG(2,1),IF(BPF_JEQ,0,0,NO-41),ARG(2,0),IF(BPF_JGT,PROT_READ|PROT_WRITE|PROT_EXEC,NO-43,0),
    /*43*/RET(SECCOMP_RET_ALLOW),RET(SECCOMP_RET_KILL_PROCESS)};
  _Static_assert(sizeof f/sizeof*f==NO+1,"jumps");
  if(install(f,NO+1,0))DIE(22);
  // Only now: the first lane waits for what it says there, and nothing of a guest is there before.
  helper();__builtin_unreachable();
}
