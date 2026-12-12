/*
 * lightc — _start for x86_64
 *
 * When the kernel loads an ELF, the stack looks like:
 *
 *   [top of stack]
 *   argc            <- %rsp
 *   argv[0]
 *   argv[1]
 *   ...
 *   argv[argc]      (NULL)
 *   envp[0]
 *   envp[1]
 *   ...
 *   envp[n]         (NULL)
 *   auxv[]          (ELF auxiliary vector)
 *
 * We run the startup hooks that the program links, extract argc, argv and
 * envp, and call main(argc, argv, envp). Then we run the lc_atexit
 * handlers, if the program links lifecycle.o, and call exit_group(retval),
 * which ends every thread in the process.
 *
 * Fds 0, 1 and 2. Before the hooks, _start calls lc_start_standard_fds,
 * below, which is in this object and so in every program: in a program
 * that exec gave privilege, as AT_SECURE says, it makes sure fds 0, 1 and
 * 2 are open before anything else runs, so that no file the program opens
 * becomes one of them, and ends the process where it cannot; in any other
 * it makes no system call. It is here and not in a hook because what it
 * guards is no object's own: a program that never allocates and reads no
 * startup data, and so links neither hook's object, opens files and
 * writes to fds 1 and 2 all the same.
 *
 * The startup hooks. Before main, _start calls each of these that the
 * program links, in this order, with the stack as the kernel left it, at
 * argc, in %rdi:
 *
 *   lc_tcb_bootstrap_main       tcb.o: seeds the stack protector's
 *                               canary from AT_RANDOM, then points FS at
 *                               main's control block, lc_tcb_main, while
 *                               the process has one thread, so that every
 *                               read of the thread pointer finds a block,
 *                               and every read of %fs:0x28 the canary
 *                               (see src/tcb.h and src/tcb.c)
 *   lc_runtime_init             memory.o: keeps argc, argv, envp and the
 *                               auxiliary vector for the startup data
 *                               functions, and the page size of AT_PAGESZ
 *
 * Each is a weak reference, which takes no object out of liblightc.a: a
 * program that never allocates links no heap.o, and so no thread.o, and,
 * using no TLS key, scheduler or lightio loop either, and linking no
 * object with code built with the stack protector, no tcb.o, and makes
 * no arch_prctl before main, and one that also reads neither the
 * startup data nor the page size, and uses no arena and no
 * lc_allocate_pages, links no memory.o. The hook's address is then 0, and
 * _start skips the call. It is never 0 where the program needs the
 * hook: what a hook sets is read only by functions of the object that
 * defines it, or of an object that references it, the thread pointer by
 * those of the sources that include src/tcb.h, whose reference to the
 * hook links tcb.o, the canary by code built with the stack protector,
 * whose calls of __stack_chk_fail, which tcb.o defines, link it, and the
 * startup data by memory.c's, so a program that links any of them links
 * that object, and the hook with it, and the relocation of _start's
 * reference keeps the hook's section through --gc-sections. A hook stays
 * in the object whose state it sets up, for this to hold. The objects are
 * what count: a program that calls none of the functions of an object
 * that are built with the stack protector but links the object for
 * another links tcb.o and runs the hook all the same. The one exception
 * is a program that defines its own __stack_chk_fail, which then links
 * tcb.o only for another of its symbols: src/tcb.c says what that costs
 * and how to link it all the same.
 *
 * What comes later attaches here. A step that must run before every hook,
 * as a static PIE's relocation of itself does, runs before _start: a
 * static PIE enters at _start_pie (start_pie.S), which relocates the
 * program, the hooks' GOT entries among them, makes the pages of its RELRO
 * read-only with one mprotect, and goes on as _start, so that a program
 * that is not a PIE links none of it and makes no such call: its words
 * that hold addresses and are only read are in its read-only segment from
 * the kernel's mapping on (lightc.ld). A hook that needs the
 * thread pointer goes after lc_tcb_bootstrap_main, or is part of it, as
 * the stack protector's seed is. Nothing that runs before the seed may be
 * built with the stack protector, nor have a frame live across it: _start
 * and lc_start_standard_fds here, _start_pie and its lc_start_relocate,
 * and the hook with what it calls, each built without it (src/tcb.c);
 * every later hook may be. One that reads the auxiliary vector walks it
 * from the stack in %rdi.
 */

#include "lightc/arch/x86_64/syscall_nr.h"   /* SYS_* */

.section .text
.global _start
.type _start, @function

/* Call the weak hook `hook` with the initial stack in %rdi, or nothing when
 * the program does not link it. %rsp is still the kernel's, 16-byte
 * aligned, so the hook gets the alignment of a call. A hook clobbers the
 * caller-saved registers only; %rsp is preserved, so argc, argv and envp
 * are read correctly afterwards. */
.macro START_HOOK hook
    movq    \hook\()@GOTPCREL(%rip), %rax
    testq   %rax, %rax
    jz      .Lno_hook_\@
    movq    %rsp, %rdi
    call    *%rax
.Lno_hook_\@:
.endm

_start:
    /* Clear frame pointer for clean backtraces */
    xorl    %ebp, %ebp

    /* Fds 0 to 2 of a program that exec gave privilege, before anything
     * else (lc_start_standard_fds, below). As a hook does, it takes the
     * kernel's stack and preserves %rsp. */
    movq    %rsp, %rdi
    call    lc_start_standard_fds

    START_HOOK lc_tcb_bootstrap_main
    START_HOOK lc_runtime_init

    /* argc = *rsp */
    movq    (%rsp), %rdi

    /* argv = rsp + 8 */
    leaq    8(%rsp), %rsi

    /* envp = argv + (argc + 1) * 8 */
    leaq    8(%rsi, %rdi, 8), %rdx

    /* Align stack to 16 bytes (ABI requirement) */
    andq    $-16, %rsp

    call    main

    /* Returning from main is lc_exit(retval). retval, in %eax, is kept in
     * %ebx, which a call preserves. lc_lifecycle_on_main_return runs the
     * lc_atexit handlers and makes the exit_group itself. It is a weak
     * reference, which links no lifecycle.o: in a program that has none,
     * as it never calls lc_atexit or lc_exit, its GOT entry is 0 and we go
     * straight to the exit_group. %rsp is 16-byte aligned again after
     * main's return, as the call needs. */
    movl    %eax, %ebx
    movq    lc_lifecycle_on_main_return@GOTPCREL(%rip), %rax
    testq   %rax, %rax
    jz      1f
    movl    %ebx, %edi
    call    *%rax

    /* exit_group(retval). Not SYS_exit: that ends only this thread, so a
     * process with other threads would keep running. exit_group does not
     * return; hlt faults if it ever did. */
1:  movl    %ebx, %edi
    movl    $231, %eax      /* SYS_exit_group */
    syscall
    hlt

.size _start, . - _start

/*
 * lc_start_standard_fds(stack): fds 0, 1 and 2 of a program that exec
 * gave privilege, with the stack as the kernel left it, at argc, in %rdi.
 *
 * A program that runs setuid, setgid or with file capabilities starts with
 * the fds its caller left it, and the caller may have closed any of 0, 1
 * and 2. The first file the program opens would then take the lowest of
 * them and become its standard input, output or error: what it writes to
 * fd 1, and the line of lc_panic, __stack_chk_fail or a log to fd 2, would
 * go into that file. So where the first
 * AT_SECURE of the auxiliary vector is not 0, this checks fds 0, 1 and 2
 * in that order with fcntl(F_GETFD), and opens each that is closed (EBADF)
 * on a file that takes nothing in and gives nothing out: fd 0 on /dev/full
 * write-only, so that a read of it fails, and fds 1 and 2 on /dev/null
 * read-only, so that a write to them fails, each with O_NOFOLLOW and
 * without O_CLOEXEC, so that a program it executes gets them too. Each fd
 * below it is open by then, so the open gives the fd that was closed, and
 * fstat then checks that it is the character device it names, 1:7 or 1:3.
 * An fd that is open stays as it is.
 *
 * Where it cannot, as when fcntl fails with another errno, the open fails
 * or gives another fd, or the file is not that device, the program does
 * not run: the process ends with exit_group(127), the status a dynamic
 * loader gives a program it cannot start, having written nothing, as it
 * has no fd 2 it could trust. Where even that returns, as under a seccomp
 * filter that answers it with an errno, hlt faults.
 *
 * With AT_SECURE 0, or none, it makes no system call. It makes its own,
 * and has no frame of C, so it needs neither the thread pointer nor the
 * canary, and it clobbers the caller-saved registers only: no header
 * declares it, but tests/test_standard_fds.c calls it as the C function
 * void lc_start_standard_fds(const uint64_t *stack), on stacks it builds.
 * The values below are the kernel's for x86_64, as <lightc/syscall.h>
 * names them, and struct stat's offsets of <asm/stat.h>.
 */
.global lc_start_standard_fds
.type lc_start_standard_fds, @function
lc_start_standard_fds:
    /* The vector: past argc, argv's pointers and NULL, and envp's. */
    movq    (%rdi), %rax
    leaq    16(%rdi,%rax,8), %rdi
1:  movq    (%rdi), %rax
    addq    $8, %rdi
    testq   %rax, %rax
    jnz     1b
    /* Its first AT_SECURE: none, or 0, leaves nothing to do. */
2:  movq    (%rdi), %rax
    testq   %rax, %rax              /* AT_NULL */
    jz      .Lstd_return
    addq    $16, %rdi
    cmpq    $23, %rax               /* AT_SECURE */
    jne     2b
    cmpq    $0, -8(%rdi)
    jne     .Lstd_secure
.Lstd_return:
    ret

    /* %r8 is the fd, 0 to 2, and %r9 the device it must be. A struct
     * stat, 144 bytes, is on the stack. syscall keeps every register but
     * %rax, %rcx and %r11. */
.Lstd_secure:
    subq    $152, %rsp
    xorl    %r8d, %r8d
3:  movl    $SYS_fcntl, %eax
    movl    %r8d, %edi
    movl    $1, %esi                /* F_GETFD */
    xorl    %edx, %edx
    syscall
    testq   %rax, %rax
    jns     5f                      /* open */
    cmpq    $-9, %rax               /* -EBADF: closed */
    jne     .Lstd_refuse
    leaq    .Lstd_dev_full(%rip), %rsi
    movl    $0400001, %edx          /* O_WRONLY | O_NOFOLLOW */
    movl    $0x107, %r9d            /* 1:7, as st_rdev holds it */
    testl   %r8d, %r8d
    jz      4f
    leaq    .Lstd_dev_null(%rip), %rsi
    movl    $0400000, %edx          /* O_RDONLY | O_NOFOLLOW */
    movl    $0x103, %r9d            /* 1:3 */
4:  movl    $SYS_openat, %eax
    movq    $-100, %rdi             /* AT_FDCWD */
    xorl    %r10d, %r10d
    syscall
    cmpq    %r8, %rax
    jne     .Lstd_refuse            /* it failed, or gave another fd */
    movl    $SYS_fstat, %eax
    movl    %r8d, %edi
    movq    %rsp, %rsi
    syscall
    testq   %rax, %rax
    jnz     .Lstd_refuse
    movl    24(%rsp), %eax          /* st_mode */
    andl    $0170000, %eax          /* S_IFMT */
    cmpl    $0020000, %eax          /* S_IFCHR */
    jne     .Lstd_refuse
    cmpq    %r9, 40(%rsp)           /* st_rdev */
    jne     .Lstd_refuse
5:  incl    %r8d
    cmpl    $3, %r8d
    jb      3b
    addq    $152, %rsp
    ret

.size lc_start_standard_fds, . - lc_start_standard_fds

/*
 * lc_start_refuse: the program does not run. The process ends with
 * exit_group(127), having written nothing, and hlt faults where even that
 * returns, as lc_start_standard_fds says. It is that function's way out,
 * and _start_pie's (start_pie.S) where the mprotect of a static PIE's
 * RELRO pages fails. It is reached with a jump, from code that runs
 * before the hooks, and needs no stack.
 */
.global lc_start_refuse
.type lc_start_refuse, @function
lc_start_refuse:
.Lstd_refuse:
    movl    $127, %edi
    movl    $SYS_exit_group, %eax
    syscall
    hlt

.size lc_start_refuse, . - lc_start_refuse

.section .rodata
.Lstd_dev_full:
    .asciz  "/dev/full"
.Lstd_dev_null:
    .asciz  "/dev/null"

/* The startup hooks, in tcb.o and memory.o when the program links them. */
.weak lc_tcb_bootstrap_main
.weak lc_runtime_init

/* In lifecycle.o, when the program links it. */
.weak lc_lifecycle_on_main_return

/* No executable stack: without this note, ld assumes this object needs one. */
.section .note.GNU-stack,"",@progbits
