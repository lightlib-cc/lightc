/*
 * allocator.c: <lightc/allocator.h>, an allocator a library can be handed.
 *
 * Each call switches on the allocator's kind and calls that kind's code
 * directly: there is no table of function pointers to overwrite. A kind
 * that is none of the four, or a context that cannot be its kind's, traps.
 *
 * The heap is reached through weak references only, as _start reaches its
 * hooks: a program links heap.o through lc_allocator_heap, which is there,
 * or through its own use of the heap, and otherwise these references are
 * 0, and a heap allocator made by hand traps here at its first use. The
 * arena and the pages are in memory.o, which has no reference to the heap.
 *
 * The arena and buffer kinds bump a pointer, as lc_arena_allocate does;
 * their free does nothing, and a reallocation of the block allocated last
 * moves the end of their memory in use when it can. The pages kind maps
 * each block, and unmaps the pages a shrink no longer needs.
 */

#include <lightc/allocator.h>
#include <lightc/heap.h>
#include <lightc/memory.h>
#include <lightc/string.h>
#include <lightc/syscall.h>

/* The heap, as weak references: 0 in a program that links no heap.o. Each
 * is declared again with the attribute, after <lightc/heap.h>, so that a
 * declaration that no longer matches the heap's fails to compile. */
[[gnu::weak]] lc_result_ptr lc_heap_allocate(size_t size);
[[gnu::weak]] lc_result_ptr lc_heap_allocate_zeroed(size_t size);
[[gnu::weak]] lc_result_ptr lc_heap_reallocate(void *ptr, size_t new_size);
[[gnu::weak]] void lc_heap_free(void *ptr);
/* In heap.o, declared by no header: traps unless `ptr` is a live block of
 * the heap whose header has `size`. */
[[gnu::weak]] void lc_heap_check_block(const void *ptr, size_t size);

/* The alignment every block of the heap has, and the most the heap kind
 * takes until the heap aligns blocks further (ROADMAP B.2). */
#define HEAP_ALIGNMENT ((size_t)16)

/* Stop the program: an allocator that is none of lightc's, or a block that
 * cannot be the allocator's, is a bug or a corruption, not an input. */
[[noreturn, gnu::cold]]
static void allocator_trap(const char *message, size_t length) {
    lc_kernel_write_bytes(2, message, length);
    __builtin_trap();
}

#define TRAP(text) allocator_trap("lightc: " text "\n", sizeof("lightc: " text "\n") - 1)

static inline bool is_power_of_two(size_t value) {
    return value != 0 && (value & (value - 1)) == 0;
}

/* --- The heap --- */

/* An allocator of the heap kind has no context, and needs heap.o linked. */
static void heap_check(lc_allocator allocator) {
    if (allocator.context != NULL) TRAP("heap allocator with a context");
    if (lc_heap_allocate == NULL || lc_heap_check_block == NULL)
        TRAP("heap allocator in a program that links no heap");
}

/* --- The arena and the buffer: a pointer bumped through memory --- */

typedef struct {
    uint8_t  *base;
    size_t    capacity;
    size_t   *used;
    lc_arena *arena;     /* the arena, whose statistics to keep, or NULL */
} bump;

/* The memory of an arena or buffer allocator, checked: it traps for a
 * context of NULL and for state that no arena or buffer has. */
static bump bump_of(lc_allocator allocator) {
    bump b;
    if (allocator.context == NULL) TRAP("arena or buffer allocator without its context");
    if (allocator.kind == LC_ALLOCATOR_ARENA) {
        lc_arena *arena = allocator.context;
        b = (bump){ arena->base, arena->capacity, &arena->used, arena };
    } else {
        lc_allocator_buffer *buffer = allocator.context;
        b = (bump){ buffer->base, buffer->capacity, &buffer->used, NULL };
    }
    if (*b.used > b.capacity ||
        (b.base == NULL && b.capacity != 0) ||
        b.capacity > UINTPTR_MAX - (uintptr_t)b.base)
        TRAP("arena or buffer allocator whose state is corrupt");
    return b;
}

/* Set the end of the memory in use, keeping an arena's peak as
 * lc_arena_allocate does. */
static void bump_set_used(bump b, size_t used, bool allocation) {
    *b.used = used;
#if LC_STATS
    if (b.arena != NULL) {
        if (allocation) b.arena->alloc_count++;
        if (used > b.arena->peak_used) b.arena->peak_used = used;
    }
#else
    (void)allocation;
#endif
}

static lc_result_ptr bump_allocate(bump b, size_t size, size_t alignment) {
    /* Align the address, not the offset: the base may be aligned less than
     * the alignment asked. */
    uintptr_t next = (uintptr_t)b.base + *b.used;
    if (alignment - 1 > UINTPTR_MAX - next) return lc_err_ptr(LC_ERR_NOMEM);
    uintptr_t aligned = (next + (alignment - 1)) & ~(uintptr_t)(alignment - 1);
    size_t offset = (size_t)(aligned - (uintptr_t)b.base);
    if (offset > b.capacity || size > b.capacity - offset) return lc_err_ptr(LC_ERR_NOMEM);
    bump_set_used(b, offset + size, true);
    return lc_ok_ptr(b.base + offset);
}

/* The offset of the block at `ptr`, of `size` bytes, in the memory; traps
 * when the block is not all inside it. */
static size_t bump_offset(bump b, const void *ptr, size_t size) {
    uintptr_t at = (uintptr_t)ptr, base = (uintptr_t)b.base;
    if (at < base || at - base > b.capacity || size > b.capacity - (at - base))
        TRAP("block freed or resized to an arena or buffer it is not in");
    return (size_t)(at - base);
}

static lc_result_ptr bump_reallocate(bump b, void *ptr, size_t old_size, size_t new_size,
                                     size_t alignment) {
    size_t offset = bump_offset(b, ptr, old_size);
    /* The block allocated last ends where the memory in use does: move
     * that end, when the block is aligned as asked and there is room. */
    if (offset + old_size == *b.used && ((uintptr_t)ptr & (alignment - 1)) == 0 &&
        new_size <= b.capacity - offset) {
        bump_set_used(b, offset + new_size, false);
        return lc_ok_ptr(ptr);
    }
    lc_result_ptr moved = bump_allocate(b, new_size, alignment);
    if (moved.error != 0) return moved;
    lc_bytes_copy(moved.value, ptr, old_size < new_size ? old_size : new_size);
    return moved;
}

/* --- Pages --- */

/* The pages of LC_PAGE_SIZE that `size` bytes take; false when that many
 * bytes would wrap. */
static bool page_count(size_t size, size_t *count) {
    if (size > SIZE_MAX - (LC_PAGE_SIZE - 1)) return false;
    *count = (size + (LC_PAGE_SIZE - 1)) / LC_PAGE_SIZE;
    return true;
}

/* Unmap the end of a mapping, from `start` to `end`, where the mapping
 * ends, in whole pages of the kernel's. A kernel page of 16 or 64 KiB
 * that holds `start` stays mapped: the munmap of the block's free, of its
 * count of LC_PAGE_SIZE pages, which the kernel rounds up to its pages,
 * unmaps it then. */
static void pages_unmap_tail(uintptr_t start, uintptr_t end) {
    uintptr_t kernel_page = (uintptr_t)lc_runtime_page_size();
    uintptr_t from = (start + (kernel_page - 1)) & ~(kernel_page - 1);
    uintptr_t to = (end + (kernel_page - 1)) & ~(kernel_page - 1);
    if (from < to) (void)lc_kernel_unmap_memory((void *)from, (size_t)(to - from));
}

static lc_result_ptr pages_allocate(size_t size, size_t alignment) {
    size_t count;
    if (!page_count(size, &count)) return lc_err_ptr(LC_ERR_NOMEM);
    if (alignment <= LC_PAGE_SIZE) return lc_allocate_pages(count);

    /* Map enough to find an address so aligned in the mapping, then give
     * back what is before and after the block. A mapping starts on a page
     * of the kernel's: with an alignment below that page it is aligned as
     * asked already, and with one above, the head is in whole such pages. */
    size_t total;
    if (__builtin_add_overflow(count, alignment / LC_PAGE_SIZE - 1, &total))
        return lc_err_ptr(LC_ERR_NOMEM);
    lc_result_ptr mapping = lc_allocate_pages(total);
    if (mapping.error != 0) return mapping;
    uintptr_t raw = (uintptr_t)mapping.value;
    uintptr_t aligned = (raw + (alignment - 1)) & ~(uintptr_t)(alignment - 1);
    if (aligned > raw) (void)lc_kernel_unmap_memory((void *)raw, (size_t)(aligned - raw));
    pages_unmap_tail(aligned + count * LC_PAGE_SIZE, raw + total * LC_PAGE_SIZE);
    return lc_ok_ptr((void *)aligned);
}

/* The page count of the block at `ptr`, of `size` bytes; traps for a
 * pointer that is not at the start of a page, or a size no block has. */
static size_t pages_of_block(const void *ptr, size_t size) {
    size_t count;
    if (((uintptr_t)ptr & (LC_PAGE_SIZE - 1)) != 0 || !page_count(size, &count))
        TRAP("block freed or resized to the pages allocator that it did not allocate");
    return count;
}

static lc_result_ptr pages_reallocate(void *ptr, size_t old_size, size_t new_size,
                                      size_t alignment) {
    size_t old_count = pages_of_block(ptr, old_size), new_count;
    if (!page_count(new_size, &new_count)) return lc_err_ptr(LC_ERR_NOMEM);
    if (new_count <= old_count && ((uintptr_t)ptr & (alignment - 1)) == 0) {
        uintptr_t at = (uintptr_t)ptr;
        if (new_count < old_count)
            pages_unmap_tail(at + new_count * LC_PAGE_SIZE, at + old_count * LC_PAGE_SIZE);
        return lc_ok_ptr(ptr);
    }
    lc_result_ptr moved = pages_allocate(new_size, alignment);
    if (moved.error != 0) return moved;
    lc_bytes_copy(moved.value, ptr, old_size < new_size ? old_size : new_size);
    lc_free_pages(ptr, old_count);
    return moved;
}

/* --- The allocator --- */

lc_allocator lc_allocator_from_buffer(lc_allocator_buffer *buffer, void *memory, size_t size) {
    /* Memory whose end would wrap is no memory a caller has: give no room
     * rather than hand out addresses past the end of the address space. */
    if (memory == NULL || size > UINTPTR_MAX - (uintptr_t)memory) size = 0;
    buffer->base = memory;
    buffer->capacity = size;
    buffer->used = 0;
    return (lc_allocator){ .kind = LC_ALLOCATOR_BUFFER, .context = buffer };
}

static lc_result_ptr allocate(lc_allocator allocator, size_t size, size_t alignment, bool zeroed) {
    if (size == 0) size = 1;
    switch (allocator.kind) {
    case LC_ALLOCATOR_HEAP:
        heap_check(allocator);
        if (!is_power_of_two(alignment) || alignment > HEAP_ALIGNMENT)
            return lc_err_ptr(LC_ERR_INVAL);
        return zeroed ? lc_heap_allocate_zeroed(size) : lc_heap_allocate(size);
    case LC_ALLOCATOR_ARENA:
    case LC_ALLOCATOR_BUFFER: {
        bump b = bump_of(allocator);
        if (!is_power_of_two(alignment)) return lc_err_ptr(LC_ERR_INVAL);
        lc_result_ptr block = bump_allocate(b, size, alignment);
        /* An arena reset, and a buffer whose used was set back, hand out
         * memory written before. */
        if (zeroed && block.error == 0) lc_bytes_fill(block.value, 0, size);
        return block;
    }
    case LC_ALLOCATOR_PAGES:
        if (allocator.context != NULL) TRAP("pages allocator with a context");
        if (!is_power_of_two(alignment)) return lc_err_ptr(LC_ERR_INVAL);
        return pages_allocate(size, alignment);   /* new mappings are zeros */
    default:
        TRAP("allocator of a kind lightc does not have");
    }
}

lc_result_ptr lc_allocator_allocate(lc_allocator allocator, size_t size, size_t alignment) {
    return allocate(allocator, size, alignment, false);
}

lc_result_ptr lc_allocator_allocate_zeroed(lc_allocator allocator, size_t size, size_t alignment) {
    return allocate(allocator, size, alignment, true);
}

lc_result_ptr lc_allocator_reallocate(lc_allocator allocator, void *ptr, size_t old_size,
                                      size_t new_size, size_t alignment) {
    if (ptr == NULL) return allocate(allocator, new_size, alignment, false);
    if (old_size == 0) old_size = 1;
    if (new_size == 0) new_size = 1;
    switch (allocator.kind) {
    case LC_ALLOCATOR_HEAP:
        heap_check(allocator);
        lc_heap_check_block(ptr, old_size);
        if (!is_power_of_two(alignment) || alignment > HEAP_ALIGNMENT)
            return lc_err_ptr(LC_ERR_INVAL);
        return lc_heap_reallocate(ptr, new_size);
    case LC_ALLOCATOR_ARENA:
    case LC_ALLOCATOR_BUFFER: {
        bump b = bump_of(allocator);
        if (!is_power_of_two(alignment)) return lc_err_ptr(LC_ERR_INVAL);
        return bump_reallocate(b, ptr, old_size, new_size, alignment);
    }
    case LC_ALLOCATOR_PAGES:
        if (allocator.context != NULL) TRAP("pages allocator with a context");
        if (!is_power_of_two(alignment)) return lc_err_ptr(LC_ERR_INVAL);
        return pages_reallocate(ptr, old_size, new_size, alignment);
    default:
        TRAP("allocator of a kind lightc does not have");
    }
}

void lc_allocator_free(lc_allocator allocator, void *ptr, size_t size) {
    if (size == 0) size = 1;
    switch (allocator.kind) {
    case LC_ALLOCATOR_HEAP:
        heap_check(allocator);
        if (ptr == NULL) return;
        lc_heap_check_block(ptr, size);
        lc_heap_free(ptr);
        return;
    case LC_ALLOCATOR_ARENA:
    case LC_ALLOCATOR_BUFFER: {
        bump b = bump_of(allocator);
        if (ptr != NULL) (void)bump_offset(b, ptr, size);
        return;
    }
    case LC_ALLOCATOR_PAGES:
        if (allocator.context != NULL) TRAP("pages allocator with a context");
        if (ptr == NULL) return;
        lc_free_pages(ptr, pages_of_block(ptr, size));
        return;
    default:
        TRAP("allocator of a kind lightc does not have");
    }
}
