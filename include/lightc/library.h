#ifndef LIGHTC_LIBRARY_H
#define LIGHTC_LIBRARY_H

#include "types.h"

/*
 * Dynamic library loader — parse ELF, map segments, resolve symbols.
 * Our own dlopen/dlsym, built from scratch.
 *
 *   lc_library *lib = lc_library_open("./plugin.so");
 *   int (*add)(int, int) = lc_library_find_symbol(lib, "add");
 *   int result = add(2, 3);  // 5
 *   lc_library_close(lib);
 *
 * lc_library_open loads an ELF64 shared object of this arch that needs no
 * other object: it searches none for the symbols the library imports, but
 * gives those of the stack protector, __stack_chk_fail and on aarch64
 * __stack_chk_guard, which code built with it imports, the program's
 * own, so that a library built with the compiler's default flags, which
 * add it on most distributions, loads, and checks its frames with the
 * program's canary. It maps the library with the kernel's page size, at
 * a base that keeps the largest p_align of its PT_LOADs, applies every
 * relocation at once
 * (DT_RELA, DT_JMPREL and DT_RELR; RELATIVE, GLOB_DAT, JUMP_SLOT and
 * R_X86_64_64 or R_AARCH64_ABS64), makes PT_GNU_RELRO read-only, then runs
 * DT_INIT and .init_array. The file is open close-on-exec while it reads
 * it. It loads a regular file only: it opens path with O_NONBLOCK and
 * O_NOCTTY, so that the open of a FIFO does not wait for a writer and a
 * terminal never becomes the controlling one, and checks what it opened
 * with one statx of the fd before it reads a byte. The open reaches what
 * path names before the refusal, as lc_file_map's does: a device's driver
 * sees an open and a close. It fails, and leaves nothing mapped, with
 *   LC_ERR_ISDIR          for a directory;
 *   LC_ERR_NODEV          for any other file that is not regular, as a FIFO
 *                         or a device;
 *   LC_ERR_AGAIN          for a file that another process holds a lease
 *                         on, as fcntl(2) has it: the open, with
 *                         O_NONBLOCK, does not wait for the lease's break;
 *   LC_ERR_NODATA         when the statx that checks the file gives no
 *                         type;
 *   the kernel's errno    when open, statx, read, lseek, mmap or mprotect
 *                         fails: ENOENT, EACCES, ENOTDIR, ENXIO for a
 *                         socket, ENOMEM and the rest;
 *   LC_ERR_UNSUPPORTED    for what a valid library may need and the loader
 *                         does not do: thread-local storage (PT_TLS,
 *                         DF_STATIC_TLS, a TLS relocation), IFUNC (an
 *                         IRELATIVE relocation, or one against an IFUNC
 *                         symbol) and symbol versions (DT_VERSYM); and for
 *                         a library with its own copy of lightc, one that
 *                         defines lc_heap_*, lc_tls_*, lc_tcb_* or
 *                         lc_abi_* symbols;
 *   LC_ERR_RELOC_FAILED   for a relocation against an undefined symbol that
 *                         is not weak, nor the stack protector's (a weak
 *                         one is 0), of a type no
 *                         psABI of the arch gives a shared object (COPY,
 *                         ...), or with a target outside the library;
 *   LC_ERR_MALFORMED_ELF  for a file shorter than its headers say, a
 *                         p_align that is not a power of two, a table entry
 *                         size other than ELF64's, a DT_PLTREL other than
 *                         DT_RELA, two PT_LOADs with different protections
 *                         on one page, or a table outside the library; for
 *                         a PT_LOAD whose end, rounded up to the page,
 *                         passes 2^64, or PT_LOADs whose span holds no
 *                         page, which it gives before it maps anything; for
 *                         a PT_GNU_RELRO whose end passes 2^64 or any of
 *                         whose pages lies outside the PT_LOADs' span; and
 *                         for a symbol table of which the file's bytes hold
 *                         no whole symbol, a DT_GNU_HASH table with no
 *                         bucket or whose buckets the file's bytes do not
 *                         hold, or a hash table that counts no symbol.
 *                         Every page whose protection it sets lies in the
 *                         library's own mapping.
 *
 * A library must not link liblightc.a. Its copy of lightc would keep
 * globals of its own but find its per-thread block through the thread
 * pointer, which is the host's: its TLS keys would overwrite the host's,
 * and its heap would run on the host's per-thread heap state. The check
 * above is best effort, as --exclude-libs or hidden visibility hide the
 * names it looks for. A library may use lightc's inline functions, which
 * keep no state. docs/contracts.html gives the rules for plugins.
 *
 * lc_library_find_symbol gives the address a relocation against the symbol
 * would get: an absolute symbol's value as it is. It fails with
 * LC_ERR_NOENT for a name the library does not define, and with
 * LC_ERR_UNSUPPORTED for an IFUNC or TLS symbol, which has no address to
 * give without its resolver or a TLS block.
 *
 * A lookup takes at most as many steps as the library has symbols, a count
 * lc_library_open finds once, from DT_HASH's nchain or the end of
 * DT_GNU_HASH's last chain, and holds to the symbols that lie in the file's
 * bytes from DT_SYMTAB on: a number past that, as an nchain of 2^32 - 1,
 * is cut to it. So a lookup ends whatever the hash table holds: a chain
 * that loops or has no end gives LC_ERR_NOENT for a name it has not met
 * within the count, and a walk costs at most what the file gave, not the
 * size of the library's mapping.
 */

typedef struct lc_library lc_library;

/* Load a shared library (.so file). */
[[nodiscard]] lc_result_ptr lc_library_open(const char *path);

/* Find a symbol (function or variable) by name. */
[[nodiscard]] lc_result_ptr lc_library_find_symbol(lc_library *lib, const char *name);

/* Unload the library and free resources. */
void lc_library_close(lc_library *lib);

#endif /* LIGHTC_LIBRARY_H */
