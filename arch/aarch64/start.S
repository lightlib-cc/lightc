/*
 * lightc — _start for aarch64
 *
 * Same stack layout as x86_64:
 *   sp -> argc, argv[0], ..., argv[argc]=NULL, envp[0], ..., envp[n]=NULL, auxv[]
 *
 * The startup hooks are those of arch/x86_64/start.S, which says what each
 * does, why each is a weak reference and why it is never 0 where the
 * program needs it, and where what comes later attaches. Each gets the
 * stack as the kernel left it, at argc, in x0. lc_tcb_bootstrap_main seeds
 * the stack protector's canary, which is the global __stack_chk_guard
 * here, of tcb.o, and sets TPIDR_EL0 to main's control block, which is
 * below the thread pointer here (src/tcb.h), with no system call.
 * Before them, _start calls lc_start_standard_fds, below, as on x86_64,
 * whose start.S says why: fds 0, 1 and 2 of a program that exec gave
 * privilege.
 */

#include "lightc/arch/aarch64/syscall_nr.h"   /* SYS_* */

.section .text
.global _start
.type _start, %function

/* Call the weak hook `hook` with the initial stack in x0, or nothing when
 * the program does not link it. sp is still the kernel's, 16-byte aligned,
 * and the call preserves it, so argc, argv and envp are read correctly
 * afterwards. A hook clobbers the caller-saved registers and x30 only. */
.macro START_HOOK hook
    adrp    x1, :got:\hook
    ldr     x1, [x1, :got_lo12:\hook]
    cbz     x1, .Lno_hook_\@
    mov     x0, sp
    blr     x1
.Lno_hook_\@:
.endm

_start:
    /* Clear frame pointer */
    mov     x29, #0
    mov     x30, #0

    /* Fds 0 to 2 of a program that exec gave privilege, before anything
     * else (lc_start_standard_fds, below). As a hook does, it takes the
     * kernel's stack and preserves sp. */
    mov     x0, sp
    bl      lc_start_standard_fds

    START_HOOK lc_tcb_bootstrap_main
    START_HOOK lc_runtime_init

    /* argc = *sp */
    ldr     x0, [sp]

    /* argv = sp + 8 */
    add     x1, sp, #8

    /* envp = argv + (argc + 1) * 8 */
    add     x2, x0, #1
    lsl     x2, x2, #3
    add     x2, x1, x2

    bl      main

    /* Returning from main is lc_exit(retval). retval, in w0, is kept in
     * w19, which a call preserves. lc_lifecycle_on_main_return runs the
     * lc_atexit handlers and makes the exit_group itself. It is a weak
     * reference, which links no lifecycle.o: in a program that has none,
     * as it never calls lc_atexit or lc_exit, its GOT entry is 0 and we go
     * straight to the exit_group. sp is still 16-byte aligned, as the
     * kernel gave it. */
    mov     w19, w0
    adrp    x1, :got:lc_lifecycle_on_main_return
    ldr     x1, [x1, :got_lo12:lc_lifecycle_on_main_return]
    cbz     x1, 1f
    blr     x1

    /* exit_group(retval). Not SYS_exit: that ends only this thread, so a
     * process with other threads would keep running. exit_group does not
     * return; brk traps if it ever did. */
1:  mov     w0, w19
    mov     x8, #94        /* SYS_exit_group */
    svc     #0
    brk     #0

.size _start, . - _start

/*
 * lc_start_standard_fds(stack): fds 0, 1 and 2 of a program that exec
 * gave privilege, with the stack as the kernel left it, at argc, in x0.
 * What it does, and why, is arch/x86_64/start.S's: where the first
 * AT_SECURE is not 0, each of fds 0, 1 and 2 that fcntl(F_GETFD) finds
 * closed is opened, fd 0 on /dev/full write-only and fds 1 and 2 on
 * /dev/null read-only, with O_NOFOLLOW and without O_CLOEXEC, and must
 * then be the fd that was closed and, by fstat, the character device 1:7
 * or 1:3; where it cannot be, the process ends with exit_group(127), and
 * brk traps if that returns. It clobbers x0 to x3 and x8 to x10 only, and
 * keeps x30 and sp. The values below are the kernel's for aarch64, as
 * <lightc/syscall.h> names them, and struct stat's offsets of
 * <asm-generic/stat.h>.
 */
.global lc_start_standard_fds
.type lc_start_standard_fds, %function
lc_start_standard_fds:
    /* The vector: past argc, argv's pointers and NULL, and envp's. */
    ldr     x1, [x0]
    add     x0, x0, x1, lsl #3
    add     x0, x0, #16
1:  ldr     x1, [x0], #8
    cbnz    x1, 1b
    /* Its first AT_SECURE: none, or 0, leaves nothing to do. */
2:  ldp     x1, x2, [x0], #16
    cbz     x1, .Lstd_return        /* AT_NULL */
    cmp     x1, #23                 /* AT_SECURE */
    b.ne    2b
    cbnz    x2, .Lstd_secure
.Lstd_return:
    ret

    /* x9 is the fd, 0 to 2, and x10 the device it must be. A struct
     * stat, 128 bytes, is on the stack. svc keeps every register but
     * x0. */
.Lstd_secure:
    sub     sp, sp, #128
    mov     x9, #0
3:  mov     x0, x9
    mov     x1, #1                  /* F_GETFD */
    mov     x2, #0
    mov     x8, #SYS_fcntl
    svc     #0
    tbz     x0, #63, 5f             /* open */
    cmn     x0, #9                  /* -EBADF: closed */
    b.ne    .Lstd_refuse
    adrp    x1, .Lstd_dev_full
    add     x1, x1, :lo12:.Lstd_dev_full
    mov     x2, #0100001            /* O_WRONLY | O_NOFOLLOW */
    mov     x10, #0x107             /* 1:7, as st_rdev holds it */
    cbz     x9, 4f
    adrp    x1, .Lstd_dev_null
    add     x1, x1, :lo12:.Lstd_dev_null
    mov     x2, #0100000            /* O_RDONLY | O_NOFOLLOW */
    mov     x10, #0x103             /* 1:3 */
4:  mov     x0, #-100               /* AT_FDCWD */
    mov     x3, #0
    mov     x8, #SYS_openat
    svc     #0
    cmp     x0, x9
    b.ne    .Lstd_refuse            /* it failed, or gave another fd */
    mov     x1, sp                  /* x0 is the fd */
    mov     x8, #SYS_fstat
    svc     #0
    cbnz    x0, .Lstd_refuse
    ldr     w1, [sp, #16]           /* st_mode */
    and     w1, w1, #0170000        /* S_IFMT */
    cmp     w1, #0020000            /* S_IFCHR */
    b.ne    .Lstd_refuse
    ldr     x1, [sp, #32]           /* st_rdev */
    cmp     x1, x10
    b.ne    .Lstd_refuse
5:  add     x9, x9, #1
    cmp     x9, #3
    b.lo    3b
    add     sp, sp, #128
    ret

.size lc_start_standard_fds, . - lc_start_standard_fds

/*
 * lc_start_refuse: exit_group(127), and brk where that returns, as on
 * x86_64, whose start.S says when: lc_start_standard_fds's way out, and
 * _start_pie's (start_pie.S) where the mprotect of its RELRO pages fails.
 */
.global lc_start_refuse
.type lc_start_refuse, %function
lc_start_refuse:
.Lstd_refuse:
    mov     w0, #127
    mov     x8, #SYS_exit_group
    svc     #0
    brk     #0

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
.section .note.GNU-stack,"",%progbits
