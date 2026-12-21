.text
.align 2

// void wk_process_revoke_shim(void *x0_mgr, void *x1_content, [x8 = sret])
// Preserves exact ARM64 AAPCS64 indirect return register x8 across enrichment.
.globl _wk_process_revoke_shim
_wk_process_revoke_shim:
    stp x29, x30, [sp, #-48]!
    mov x29, sp
    stp x0, x1, [sp, #16]
    stp x8, x19, [sp, #32]

    // saved = wk_enrich_before_revoke(x0, x1)
    bl  _wk_enrich_before_revoke
    mov x19, x0

    // Call original processRevokeContent(x0, x1) with exact original x8
    ldp x0, x1, [sp, #16]
    ldr x8, [sp, #32]
    adrp x16, _g_wk_orig_process_revoke@PAGE
    ldr  x16, [x16, _g_wk_orig_process_revoke@PAGEOFF]
    blr  x16

    // Restore original RevokeMsgContent::replacemsg (if saved != NULL)
    mov x0, x19
    bl  _wk_restore_after_revoke

    ldp x8, x19, [sp, #32]
    ldp x29, x30, [sp], #48
    ret

// void wk_call_sret0(void *fn, void *sret)
.globl _wk_call_sret0
_wk_call_sret0:
    mov x16, x0
    mov x8, x1
    br  x16

// void wk_call_sret1(void *fn, void *arg0, void *sret)
.globl _wk_call_sret1
_wk_call_sret1:
    mov x16, x0
    mov x0, x1
    mov x8, x2
    br  x16

// void wk_call_sret3(void *fn, void *arg0, const void *arg1, int64_t arg2, void *sret)
.globl _wk_call_sret3
_wk_call_sret3:
    mov x16, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x8, x4
    br  x16
