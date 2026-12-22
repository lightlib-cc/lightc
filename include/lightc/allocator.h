#ifndef LIGHTC_ALLOCATOR_H
#define LIGHTC_ALLOCATOR_H

#include "types.h"
#include "memory.h"

/*
 * An allocator a library can be handed.
 *
 * A library that keeps memory for its caller, as a container does, takes
 * an lc_allocator from the program and makes every allocation through it,
 * so the program chooses where that memory comes from. There are four
 * kinds, all lightc's own:
 *
 *   LC_ALLOCATOR_HEAP    the heap of <lightc/heap.h>: lc_allocator_heap()
 *   LC_ALLOCATOR_ARENA   an lc_arena of <lightc/memory.h>, whose free does
 *                        nothing: lc_allocator_from_arena(&arena)
 *   LC_ALLOCATOR_PAGES   pages of lc_allocate_pages, a mapping for each
 *                        block: lc_allocator_pages()
 *   LC_ALLOCATOR_BUFFER  a buffer the caller gives, which makes no system
 *                        call and whose free does nothing:
 *                        lc_allocator_from_buffer(&state, memory, size)
 *
 * An lc_allocator is a kind, a small number that lightc switches on, and a
 * context: the arena, the buffer's state, or NULL. It holds no function
 * pointer, and every call is direct; a program cannot bring an allocator
 * of its own. It is a value of 16 bytes, to copy into the struct of what
 * keeps it and to pass by value. A kind lightc does not have, or a context
 * that does not fit its kind, as an allocator that memory corruption
 * overwrote may hold, stops the program with a trap (SIGILL on x86_64,
 * SIGTRAP on aarch64): a zeroed lc_allocator is not one.
 *
 * Every free and reallocate takes the size the block was allocated or last
 * reallocated with, so no kind keeps a header in front of a block. Pages
 * free the count of pages that size takes, and the heap checks it against
 * its own header and traps when they differ, in every build. A size of 0
 * is taken as 1 everywhere, as a size and as an old size.
 *
 * Every allocate takes an alignment: a power of two, else LC_ERR_INVAL.
 * The heap gives 16 at most, and refuses one above 16 with LC_ERR_INVAL;
 * the other kinds take any. A block of pages is aligned to LC_PAGE_SIZE
 * whatever the alignment asked.
 *
 * The heap kind is the only one that links heap.o: lc_allocator_heap() is
 * in heap.o, and the functions below reach the heap through weak
 * references, so a program that makes no heap allocator, and allocates
 * nothing from the heap otherwise, links no heap.o, as _start's hooks do.
 * An allocator of the heap kind made by hand in such a program traps at
 * its first use. The functions below call the heap by its public names,
 * lc_heap_allocate and the rest, so a test may wrap those with the
 * linker's --wrap.
 *
 * Who may call: an allocator may be used where its kind may. The heap
 * kind's calls are heap calls, which no signal handler and no child of a
 * raw clone may make; the heap is safe between threads. The arena and
 * buffer kinds change their state with no lock: one thread at a time. The
 * pages kind makes mmap and munmap, and keeps no state.
 */

/* The kinds of lc_allocator. 0 is none of them. */
typedef enum {
    LC_ALLOCATOR_HEAP = 1,
    LC_ALLOCATOR_ARENA = 2,
    LC_ALLOCATOR_PAGES = 3,
    LC_ALLOCATOR_BUFFER = 4
} lc_allocator_kind;

/* An allocator: its kind, an lc_allocator_kind, and its context, which the
 * kind gives: the lc_arena of LC_ALLOCATOR_ARENA, the lc_allocator_buffer
 * of LC_ALLOCATOR_BUFFER, and NULL for the heap and pages. Make one with
 * lc_allocator_heap, lc_allocator_pages, lc_allocator_from_arena or
 * lc_allocator_from_buffer. */
typedef struct {
    uint32_t kind;
    void    *context;
} lc_allocator;

/* The state of an allocator of the LC_ALLOCATOR_BUFFER kind: the caller's
 * memory, its size, and how much of it is handed out, from the start. It
 * must outlive every allocator made over it; lc_allocator_from_buffer sets
 * it. */
typedef struct {
    uint8_t *base;
    size_t   capacity;
    size_t   used;
} lc_allocator_buffer;

/* The allocator of the heap, of <lightc/heap.h>. It is in heap.o, so a
 * program that calls it links the heap. */
lc_allocator lc_allocator_heap(void);

/* The allocator of pages: each block is a mapping of its own, of the pages
 * lc_allocate_pages gives, which its free unmaps. */
[[gnu::const]]
static inline lc_allocator lc_allocator_pages(void) {
    return (lc_allocator){ .kind = LC_ALLOCATOR_PAGES, .context = NULL };
}

/* The allocator of `arena`, whose free does nothing: lc_arena_reset or
 * lc_arena_destroy frees its blocks, all at once. A reallocation of the
 * block allocated last grows or shrinks it in place when the arena has
 * room. `arena` must outlive the allocator, and be used by one thread at a
 * time. */
[[gnu::const]]
static inline lc_allocator lc_allocator_from_arena(lc_arena *arena) {
    return (lc_allocator){ .kind = LC_ALLOCATOR_ARENA, .context = arena };
}

/* The allocator of the `size` bytes at `memory`, which keeps its state in
 * `buffer` and makes no system call. It hands the memory out from the
 * start, and its free does nothing; a reallocation of the block allocated
 * last grows or shrinks it in place when there is room. NULL memory, or
 * memory whose end would wrap, gives an allocator with no room. `buffer`
 * and `memory` must outlive the allocator, and be used by one thread at a
 * time; setting buffer->used to 0 frees every block at once. */
lc_allocator lc_allocator_from_buffer(lc_allocator_buffer *buffer, void *memory, size_t size);

/* Allocate `size` bytes aligned to `alignment`, a power of two, from
 * `allocator`. LC_ERR_NOMEM when there is no room or the system has no
 * memory, LC_ERR_INVAL for an alignment that is not a power of two, or
 * above 16 on the heap. */
[[nodiscard]]
lc_result_ptr lc_allocator_allocate(lc_allocator allocator, size_t size, size_t alignment);

/* Allocate `size` bytes aligned to `alignment`, filled with zeros, from
 * `allocator`; it fails as lc_allocator_allocate does. */
[[nodiscard]]
lc_result_ptr lc_allocator_allocate_zeroed(lc_allocator allocator, size_t size, size_t alignment);

/* Resize the block at `ptr`, of `old_size` bytes, to `new_size` bytes
 * aligned to `alignment`, keeping its first bytes, as many as both sizes
 * have. The block may move: use the pointer returned. On failure, which is
 * as lc_allocator_allocate's, the block is untouched and still allocated.
 * NULL `ptr` allocates. A new size of 0 is taken as 1: it frees nothing. */
[[nodiscard]]
lc_result_ptr lc_allocator_reallocate(lc_allocator allocator, void *ptr, size_t old_size,
                                      size_t new_size, size_t alignment);

/* Free the block at `ptr`, of `size` bytes, to `allocator`: the size it was
 * allocated or last reallocated with. NULL is safe to pass. The arena and
 * buffer kinds free nothing, and trap for a pointer outside their memory;
 * the heap traps for a size its header does not have. */
void lc_allocator_free(lc_allocator allocator, void *ptr, size_t size);

#endif /* LIGHTC_ALLOCATOR_H */
