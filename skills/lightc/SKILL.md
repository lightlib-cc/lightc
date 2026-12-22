---
name: lightc
description: Write, build and debug C programs on lightc, the freestanding runtime for Linux on x86_64 and aarch64 that replaces libc with raw system calls. Use when a project includes <lightc/...> headers, links liblightc or builds with `pkg-config lightc`, or when asked for a static Linux program without libc.
---

# Building programs on lightc

lightc is a C runtime for Linux on x86_64 and aarch64 with no libc under it: every function is made of raw system calls, and every program is one static binary that loads nothing at run time. A program includes `<lightc/...>` headers instead of libc's and calls `lc_` functions instead of libc's.

This skill was installed with the library, so it and the files in `reference/` describe the version that `pkg-config --modversion lightc` prints. Prefer them to what you remember of libc, and to any other copy of lightc's docs.

## Build

The installed `lightc.pc` gives the flags. The headers use C23's `[[attribute]]` syntax, which GCC 14 and clang also take as C17, and GCC 13 only as C23: compile as C23, with `-std=c23`, or `-std=c2x` with GCC 13.

```sh
cc -std=c23 -O2 $(pkg-config --cflags lightc) -c prog.c -o prog.o
cc prog.o $(pkg-config --libs lightc) -o prog
```

- Link with the compiler driver and the `--libs` flags as they are: they pass `-static-pie -nostdlib -nostartfiles`, the entry `_start_pie`, lightc's linker script and `--gc-sections`, so the binary keeps only what it reaches. Add no `-lc`, `-lm`, `-lpthread` or startup objects: lightc is all of them.
- In this release `--libs` gives `libs_pie`: a static PIE, the default kind of program, which the kernel loads at a random address in each run, and which `readelf -h prog` shows as `DYN`, with no interpreter. Its code must be PIE code, which most distributions' GCC and clang make by default. With a compiler that does not, add `$(pkg-config --variable=cflags_pie lightc)`, which is `-fPIE`, to `--cflags`, not in place of them: without it the link fails on x86_64, asking for `-fPIE`. A program that must be a static executable at a fixed address, which `readelf -h` shows as `EXEC`, links with `$(pkg-config --variable=libs_nopie lightc)` in place of `--libs`.
- The headers and the library must be of the same release. An object compiled with another minor version's headers fails to link, naming the ABI tag: rebuild it.
- Debug builds work as usual: `-O0 -g`, gdb, strace and core dumps all see an ordinary static binary, a static PIE at the base the kernel loaded it at.

## A first program

```c
#include <lightc/format.h>   /* LC_PRINT_LINE */
#include <lightc/io.h>       /* lc_file_read_all */
#include <lightc/heap.h>     /* lc_heap_free */
#include <lightc/result.h>   /* lc_result, lc_is_err, lc_error_name */
#include <lightc/syscall.h>  /* STDOUT, STDERR */

int main(int argc, char **argv, char **envp) {
    (void)envp;
    if (argc != 2) {
        LC_PRINT_LINE(STDERR, "usage: ", argv[0], " FILE");
        return 2;
    }
    uint8_t *data;
    size_t size;
    lc_result r = lc_file_read_all(argv[1], &data, &size);
    if (lc_is_err(r)) {
        LC_PRINT_LINE(STDERR, argv[1], ": ", lc_error_name(r.error));
        return 1;
    }
    uint64_t lines = 0;
    for (size_t i = 0; i < size; i++)
        if (data[i] == '\n') lines++;
    lc_heap_free(data);
    LC_PRINT_LINE(STDOUT, argv[1], ": ", lines, " lines");
    return 0;
}
```

`main` takes `(int argc, char **argv, char **envp)`, and its return value is the exit status. Returning from `main` ends the whole process, every thread with it.

`lc_file_read_all` reads whatever its path names, as a command-line tool should: a FIFO, `/dev/stdin` or `<(cmd)` too, and `/dev/zero` until memory runs out. A file in a tree that someone else can write, as a container's root, an upload directory or a plugin directory, is read with `lc_file_read_all_at` instead, which reads a regular file only, up to the bound it is given, and with `LC_FILE_READ_IN_ROOT` only inside that root.

A path in a container's root that `lc_path_join(rootfs, dest)` joins stays in the root as text only: used by name, it follows the root's symlinks out of it. Give the call the root's fd and `dest` instead: `lc_openat_in` opens in the root, `LC_FILE_WRITE_IN_ROOT` writes there, `lc_directory_create_all_at` with `LC_DIRECTORY_IN_ROOT` makes directories there and gives an fd to mount on, and `lc_directory_walk` with `LC_WALK_IN_ROOT` walks from there.

## Errors

There is no `errno`. A function reports an error in its result, in one of two ways:

- **`lc_sysret`**, from `lc_kernel_*` and `lc_syscall0` to `lc_syscall6`, the thin wrappers of single system calls: the kernel's own result, a negative errno on failure, as `-2` for `ENOENT`. `lc_result_from_sysret` turns one into an `lc_result`.
- **`lc_result`** and **`lc_result_ptr`**, from everything else: `.error` is 0 on success, else a positive errno or a library code from 4096 up, and `.value` is the result, an `int64_t` or a pointer.

```c
lc_result_ptr p = lc_heap_allocate(4096);
if (lc_ptr_is_err(p)) return 1;     /* p.error is LC_ERR_NOMEM, say */
char *buffer = p.value;
```

The error codes are `LC_ERR_<NAME>` with Linux's values, as `LC_ERR_NOENT`; `lc_error_name` gives a code's name as text. A result that must be checked is `[[nodiscard]]`, so the compiler warns when one is dropped: check it, or cast the call to `(void)` where ignoring it is right.

## Finding a function

`reference/index.md` lists every public function, one row each: its header, signature and purpose, how it reports errors, its layer, the system calls it can make, and whether the child of a raw clone may call it. Search it before writing code, and before writing a wrapper of your own:

```sh
grep -i 'directory' reference/index.md
grep '^| `lc_time_' reference/index.md
```

The comment above each declaration in the header is the full contract: read it for a function you use. The index lists functions only. Macros are in their headers: `LC_PRINT_LINE` and `LC_FORMAT` in `<lightc/format.h>`, `lc_assert` and `lc_panic` in `<lightc/assert.h>`, the `LC_ERR_` codes in `<lightc/result.h>`, the `LC_HAS_` macros in `<lightc/version.h>`. The headers are in `$(pkg-config --variable=includedir lightc)/lightc/`.

What replaces the libc you know:

| libc | lightc |
| --- | --- |
| `printf`, `fprintf`, `puts` | `LC_PRINT_LINE(fd, ...)`, which formats each argument by its type; `lc_print_string`, `lc_print_signed`, `lc_print_unsigned` (`<lightc/print.h>`) |
| `snprintf` | `LC_FORMAT(buffer, size, ...)`, or `lc_format_start`, `lc_format_add_text` and the other `lc_format_add_*`, then `lc_format_finish` |
| `malloc`, `calloc`, `realloc`, `free` | `lc_heap_allocate`, `lc_heap_allocate_zeroed`, `lc_heap_reallocate`, `lc_heap_free` (`<lightc/heap.h>`); `lc_heap_allocate_zeroed` takes one size, so check a count times a size for overflow first; arenas: `lc_arena_create` (`<lightc/memory.h>`); in a library that keeps memory for its caller, an `lc_allocator` the caller hands it, of the heap, an arena, pages or a buffer, and `lc_allocator_allocate`, `lc_allocator_reallocate` and `lc_allocator_free`, which take an alignment and the block's size (`<lightc/allocator.h>`) |
| `strlen`, `strcmp`, `strstr` | `lc_string_length`, `lc_string_compare`, `lc_string_equal`, `lc_string_find_substring` (`<lightc/string.h>`), which take lengths |
| `<ctype.h>`: `isspace`, `isdigit` and the rest | none: write the test; `isspace`'s spaces are `' '` and the bytes from `'\t'` to `'\r'` |
| `memcpy`, `memset`, `memmove`, `memcmp` | `lc_bytes_copy`, `lc_bytes_fill`, `lc_bytes_move`, `lc_bytes_compare` (`<lightc/string.h>`). No header declares `memcpy` and its kin, so code cannot call them by name; `__builtin_memcpy` works, and the calls the compiler makes itself link to lightc's |
| `fopen` and `fread` of a whole file | `lc_file_read_all`; `lc_file_read_all_at`, bounded and of a regular file only, for a tree someone else can write; `lc_file_map` (`<lightc/io.h>`) |
| buffered `FILE` reads and writes | `lc_reader_create`, `lc_reader_read_line`; `lc_writer_create`, `lc_writer_put_line`, `lc_writer_flush` |
| `open`, `read`, `write`, `close` | `lc_kernel_open_file`, `lc_kernel_read_bytes`, `lc_kernel_write_bytes`, `lc_kernel_close_file` (`<lightc/syscall.h>`) |
| `opendir`, `nftw`, `mkdir -p` | `lc_directory_open`, `lc_directory_next`, `lc_directory_walk`, `lc_directory_create_all` |
| `getenv` | `lc_env_get(name, length)` (`<lightc/memory.h>`), `LC_ERR_NOENT` when the variable is not set; also `lc_runtime_argv`, `lc_auxv_get` |
| `atoi`, `strtol`, `strtod` | `lc_parse_int64(text, length, min, max)`, `lc_parse_uint64`, `lc_parse_f64` (`<lightc/parse.h>`), stricter than libc's: the whole text must be the number, so a space, a `+` or a zero in front (`007`) gives `LC_ERR_INVAL`, and a value outside min to max `LC_ERR_RANGE` |
| `exit`, `atexit`, `abort`, `assert` | `lc_exit`, `lc_atexit`, `lc_panic`, `lc_assert` (`<lightc/assert.h>`, checked in every build) |
| `pthread_create`, `pthread_join` | `lc_thread_create`, `lc_thread_join`, `lc_thread_join_result` (`<lightc/thread.h>`); a thread's function is an `lc_thread_func`, `int32_t (*)(void *)`, not pthread's `void *(*)(void *)` |
| mutexes, condition variables, `pthread_once` | `lc_mutex` (`LC_MUTEX_INIT`), `lc_condvar_wait`, `lc_rwlock_read_lock`, `lc_call_once` |
| `pthread_key_create`, `thread_local` | `lc_tls_key_create`, `lc_tls_set`, `lc_tls_get` |
| `clock_gettime`, `time`, `nanosleep` | `lc_time_now_ns(LC_CLOCK_MONOTONIC)`, `lc_time_now_unix`, `lc_time_sleep_milliseconds` (`<lightc/time.h>`) |
| `sigaction`, `signal` | `lc_signal_handle`, `lc_on_shutdown` for SIGTERM and SIGINT, `lc_on_crash` for a crash report (`<lightc/signal.h>`) |
| `posix_spawn`, `fork` and `exec`, `waitpid` | `lc_process_spawn`, `lc_process_wait`, `lc_wait_status_exit_code` (`<lightc/process.h>`) |
| sockets | `lc_socket_listen_on`, `lc_socket_accept_flags`, `lc_socket_connect_to`, `lc_socket_send`, `lc_socket_receive` (`<lightc/socket.h>`) |
| `poll`, `epoll`, async I/O | `lc_poll` (`<lightc/event.h>`); io_uring: `lc_async_ring_create` (`<lightc/async.h>`); coroutines: `lc_scheduler_create` (`<lightc/coroutine.h>`) |
| `getrandom`, `sysconf` | `lc_random_bytes`; `lc_cpu_count_available`, `lc_runtime_page_size` |
| `syslog`, logging | `lc_log`, `lc_log_set_level`, `lc_log_set_format` (`<lightc/log.h>`) |
| `<math.h>` | `<lightc/math.h>`: `lc_sqrt`, `lc_floorf`, `lc_expf`, `lc_sinf` and more, correctly rounded, with the same bits on both arches |
| `dlopen` | `lc_library_open`, for plugins built for lightc only |

## What a program on lightc must not do

- **Include libc's headers**, such as `<stdio.h>`, `<stdlib.h>`, `<string.h>`, `<unistd.h>` or `<pthread.h>`. Only the compiler's freestanding headers are there: `<stdint.h>`, `<stddef.h>`, `<stdbool.h>`, `<stdarg.h>`, `<stdatomic.h>`, `<limits.h>`, `<float.h>`. The compiler's intrinsics headers, such as `<immintrin.h>`, work too.
- **Use `thread_local`, constructors or destructors.** lightc gives a program no static TLS and runs no `.init_array`, and its linker script fails the link with a message that says so. Use `lc_tls_key_create` for per-thread data, and call initialization from `main`.
- **Define a name of lightc's**: any `lc_` name, `__stack_chk_fail`, or `memcpy` and its kin. lightc defines them.
- **Start threads any other way than `lc_thread_create`.** The child of a raw `clone` has no lightc thread of its own, and may call only the functions that `reference/index.md` marks clone-safe.
- **Free memory of one allocator with another**: `lc_file_read_all`'s buffer, for one, is freed with `lc_heap_free`, and a block of an `lc_allocator` with `lc_allocator_free`, given the same allocator and the block's size.

## Seccomp and sandboxes

`reference/syscalls.tsv` lists, one line each, every function and a system call it can make, so a seccomp allow-list can be built from the functions a program calls. `<lightc/syscall_table.h>` gives the numbers of both arches for a filter.

Before `main`, a program makes no system call, unless:

- on x86_64, it links code built with the stack protector, as most compilers' defaults give, or it allocates, starts a thread, or uses a TLS key, a scheduler or the lightio loop: then it makes one `arch_prctl` to set its thread pointer;
- it is a static PIE: one `mprotect`, which makes its relocated data read-only, and the process ends with status 127 where that fails;
- exec gave it privilege (setuid, setgid or file capabilities): it makes sure fds 0 to 2 are open, and ends where it cannot.

A filter that is in force at `execve` must allow those.

## Building against more than one release

Each lightc release pins its API, and a project pins the release it builds with. To build against an older one too, test the feature macros of `<lightc/version.h>`: `reference/features.txt` lists each `LC_HAS_` macro, the release that added it and the functions it covers.

```c
#include <lightc/version.h>
#ifndef LC_HAS_COROUTINE_CONTEXT
/* this lightc lacks lc_coroutine_stack_map and its kin: keep a copy of your own */
#endif
```

`LC_VERSION_MAJOR`, `LC_VERSION_MINOR` and `LC_VERSION_PATCH`, and `lc_version()`, give the release itself.

## Modules that are leaving

lightc keeps to what a runtime needs. 0.3.0 removes these modules, and 0.2.x only fixes them, so do not start using them: the containers of `<lightdata/array.h>`, `<lightdata/hashmap.h>`, `<lightdata/list.h>` and `<lightdata/ringbuf.h>`; `<lightc/sort.h>`; `<lightc/digest.h>` (SHA-256 and CRC-32); `<lightc/deflate.h>`; and lightio, `<lightio/lightio.h>`. They move to libraries of their own built on lightc.

## More

- `reference/index.md`, `reference/syscalls.tsv` and `reference/features.txt`: this release's API, as above.
- The headers: each declaration's comment is its contract.
- https://lightc.lightlib.cc/ explains the core and its conventions, the contracts a program can rely on, the heap, threads, coroutines and async I/O, with a migration guide for each release. It documents the latest release, which may be newer than this one.
