/* 3.18.107-ga93fc93 - OPPO Watch 46mm eSIM (beluga / OW19W2_11_A.52)
 * Qualcomm MSM8909W, ARMv7 32-bit, Android 8.1
 * Offsets derived from System.map + pahole on compiled vmlinux
 * KIMAGE_TEXT_BASE = 0xc0008000, P0_PHYS_OFFSET = 0x80000000
 */

OFFSETS_ENTRY(
    "3.18.107-ga93fc93",
    STRUCT_OFFSETS_3_18,

    /* Physical load address: MSM8909W loads kernel at 0x80008000 */
    .kernel_phys_load = 0x80008000,

    /* pselect waiter shift: 0 = use target.h default */
    .pselect_waiter_shift = 0,

    /* === Symbol offsets (addr - KIMAGE_TEXT_BASE) === */
    .off_init_task           = 0x0140d580, /* 0xc1415580 */
    .off_init_cred           = 0x0141598c, /* 0xc141d98c */
    .off_root_task_group     = 0x01513ec0, /* 0xc151bec0 */
    .off_selinux_enforcing   = 0x01510000, /* 0xc1518000 */
    .off_selinux_blob_sizes  = 0,          /* not present in 3.18 */
    .off_security_hook_heads = 0x010bc314, /* 0xc10c4314 */
    .off_kmalloc_caches      = 0x0153fdac, /* 0xc1547dac */

    .off_anon_pipe_buf_ops   = 0x00d0abc0, /* 0xc0d12bc0 */
    .off_ashmem_misc_fops    = 0,          /* not present in 3.18 */
    .off_ashmem_fops         = 0x00d8e280, /* 0xc0d96280 */
    .off_ashmem_ioctl        = 0x00892bec, /* 0xc089abec */
    .off_ashmem_compat_ioctl = 0,          /* not present in 3.18 */
    .off_ashmem_mmap         = 0x008925e4, /* 0xc089a5e4 */
    .off_ashmem_open         = 0x00892554, /* 0xc089a554 */
    .off_ashmem_release      = 0x008924cc, /* 0xc089a4cc */
    .off_ashmem_show_fdinfo  = 0,          /* not present in 3.18 */

    .off_configfs_read_iter      = 0x0030513c, /* configfs_read_file 0xc030d13c */
    .off_configfs_bin_write_iter = 0x003052fc, /* configfs_read_bin_file 0xc030d2fc */
    .off_copy_splice_read        = 0,
    .off_noop_llseek             = 0x0028f990, /* 0xc0297990 */

    /* KASLR slide: 3.18 has fixed load addr */
    .off_slide_nfulnl_logger = 0x01407618, /* 0xc140f618 */
    .off_slide_loggers_0_1   = 0,
    .off_slide_boot_id       = 0,
),
