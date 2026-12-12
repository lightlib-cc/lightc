/*
 * lightc — the entry point of a static PIE, for aarch64
 *
 * That of arch/x86_64/start_pie.S, which says why a static PIE enters
 * here, why only a static PIE links this file and why each reference is
 * strong: _start_pie calls lc_start_relocate (src/reloc.c) with the stack
 * as the kernel left it in x0 and the address the dynamic section has now
 * in x1, both computed from sp and the PC, makes the pages of the RELRO
 * region it returns, the start in x0 and the size in x1, read-only with
 * one mprotect, or ends the process with exit_group(127) at
 * lc_start_refuse (start.S) where that fails, as that file says, then
 * goes on as _start (start.S). sp is the kernel's, 16-byte aligned, and
 * lc_start_relocate and the svc preserve it, so _start reads argc from it.
 */

#include "lightc/arch/aarch64/syscall_nr.h"   /* SYS_mprotect */

.section .text.lightc_start_pie,"ax",%progbits
.balign 4
.global _start_pie
.type _start_pie, %function

_start_pie:
    /* The end of the frame chain, as in _start */
    mov     x29, #0
    mov     x30, #0
    mov     x0, sp
    adrp    x1, _DYNAMIC
    add     x1, x1, :lo12:_DYNAMIC
    bl      lc_start_relocate
    /* mprotect(start, size, PROT_READ) of the RELRO pages, unless size is
     * 0. The branch to lc_start_refuse is a b, whose reach is the whole
     * of any program, not a cbnz, whose is 1 MiB. */
    cbz     x1, 1f
    mov     x2, #1                  /* PROT_READ */
    mov     x8, #SYS_mprotect
    svc     #0
    cbz     x0, 1f
    b       lc_start_refuse
1:  b       _start

.size _start_pie, . - _start_pie

/* The dynamic section, which the link of a PIE defines. Hidden, so that the
 * link resolves the PC-relative reference itself. */
.hidden _DYNAMIC

/* No executable stack: without this note, ld assumes this object needs one. */
.section .note.GNU-stack,"",%progbits
