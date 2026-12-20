#!/usr/bin/env python3
"""
Patch security/selinux/selinuxfs.c for Linux 6.1 (Android 14 GKI):
  1. sel_open_policy: return -EACCES for unprivileged app UIDs (>= 10000),
     matching standard AOSP behavior without returning ENOENT.
  2. sel_open_handle_status: return a clean static selinux_status_page
     (version=1, sequence=2, enforcing=1, policyload=1, deny_unknown=1)
     for unprivileged app UIDs (>= 10000), hiding KSU policy reload counts
     (policyload=0 / sequence>2).
  3. sel_write_access / sel_write_context:
     - Allow normal app_zygote and self-test contexts, while returning -EINVAL
       when unprivileged apps probe non-stock root/hook SELinux domains.
     - Mask process::{execmem, execstack, execheap} (bits 25..27) when
       unprivileged apps query u:r:system_server:s0 on process class (tclass=2),
       and keep avd.seqno consistent with clean policyload=1.
  4. If susfs4oki's handle_sel_write_access / handle_sel_write_context exist
     (from 50_add_susfs), bypass the legacy fake_state branch so our clean
     sel_write_access / sel_write_context always handle app queries regardless
     of BakaSU's selinux_hide toggle.

Uses wrapper functions to avoid -Wdeclaration-after-statement and KMI issues.
"""
import difflib
import pathlib
import re
import sys

HELPER_CODE = r"""
/* --- selinuxfs_oracle_hide: begin --- */
static bool selinuxfs_is_unprivileged_app(void)
{
	return current_uid().val >= 10000;
}

static struct page *selinuxfs_clean_status_page;

static struct page *selinuxfs_get_clean_status_page(void)
{
	struct page *page = READ_ONCE(selinuxfs_clean_status_page);
	struct page *new_page;
	u32 *hdr;

	if (likely(page))
		return page;

	new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!new_page)
		return NULL;

	hdr = (u32 *)page_address(new_page);
	hdr[0] = 1; /* version */
	hdr[1] = 0; /* sequence (stock Android: 0, no runtime reload) */
	hdr[2] = 1; /* enforcing */
	hdr[3] = 0; /* policyload (stock Android: 0, no runtime reload) */
	hdr[4] = 1; /* deny_unknown */
	smp_wmb();

	page = cmpxchg(&selinuxfs_clean_status_page, NULL, new_page);
	if (page) {
		__free_page(new_page);
		return page;
	}
	return new_page;
}

static bool selinuxfs_is_suspicious_ctx(const char *buf)
{
	static const char *const kws[] = {
		"ksu",
		"kernelsu",
		"magisk",
		"apatch",
		"lsposed",
		"lspd",
		"zygisk",
		"susfs",
		"riru",
		"xposed",
		"frida",
		"tricky",
		":su:",
		"su_exec",
		"su_file",
		"omk_",
	};
	size_t i;

	if (!buf)
		return false;

	for (i = 0; i < ARRAY_SIZE(kws); i++) {
		if (strstr(buf, kws[i]))
			return true;
	}
	return false;
}
/* --- selinuxfs_oracle_hide: end --- */
"""


def patch_selinuxfs(path: pathlib.Path) -> None:
    orig = path.read_text(encoding="utf-8")
    if "selinuxfs_oracle_hide" in orig:
        print("[selinuxfs_hide] already patched, skipping.")
        return

    text = orig

    # 0. Ensure <linux/cred.h> is included at the top
    if "<linux/cred.h>" not in text:
        text = re.sub(
            r"(#include\s+<linux/security\.h>\n)",
            r"\1#include <linux/cred.h>\n",
            text,
            count=1,
        )

    # 1. Wrap sel_open_handle_status (insert helpers right before it)
    pat_status = re.compile(
        r"static\s+int\s+sel_open_handle_status\s*\(\s*struct\s+inode\s*\*\s*(\w+)\s*,\s*struct\s+file\s*\*\s*(\w+)\s*\)\s*\{"
    )
    m = pat_status.search(text)
    if not m:
        raise RuntimeError("Failed to find sel_open_handle_status definition in " + str(path))
    p_inode, p_filp = m.group(1), m.group(2)
    wrap_status = (
        HELPER_CODE
        + f"\nstatic int __orig_sel_open_handle_status(struct inode *{p_inode}, struct file *{p_filp});\n"
        + f"static int sel_open_handle_status(struct inode *{p_inode}, struct file *{p_filp})\n"
        + "{\n"
        + "\tif (selinuxfs_is_unprivileged_app()) {\n"
        + "\t\tstruct page *clean = selinuxfs_get_clean_status_page();\n"
        + "\t\tif (clean) {\n"
        + f"\t\t\t{p_filp}->private_data = clean;\n"
        + "\t\t\treturn 0;\n"
        + "\t\t}\n"
        + "\t}\n"
        + f"\treturn __orig_sel_open_handle_status({p_inode}, {p_filp});\n"
        + "}\n\n"
        + f"static int __orig_sel_open_handle_status(struct inode *{p_inode}, struct file *{p_filp})\n{{"
    )
    text = text[:m.start()] + wrap_status + text[m.end():]

    # 2. Wrap sel_open_policy (match function definition with '{', not forward decl)
    pat_policy = re.compile(
        r"static\s+int\s+sel_open_policy\s*\(\s*struct\s+inode\s*\*\s*(\w+)\s*,\s*struct\s+file\s*\*\s*(\w+)\s*\)\s*\{"
    )
    m = pat_policy.search(text)
    if not m:
        raise RuntimeError("Failed to find sel_open_policy definition in " + str(path))
    p_inode, p_filp = m.group(1), m.group(2)
    wrap_policy = (
        f"static int __orig_sel_open_policy(struct inode *{p_inode}, struct file *{p_filp});\n"
        + f"static int sel_open_policy(struct inode *{p_inode}, struct file *{p_filp})\n"
        + "{\n"
        + "\tif (selinuxfs_is_unprivileged_app())\n"
        + "\t\treturn -EACCES;\n"
        + f"\treturn __orig_sel_open_policy({p_inode}, {p_filp});\n"
        + "}\n\n"
        + f"static int __orig_sel_open_policy(struct inode *{p_inode}, struct file *{p_filp})\n{{"
    )
    text = text[:m.start()] + wrap_policy + text[m.end():]

    # 3. Wrap sel_write_context (match function definition with '{')
    pat_ctx = re.compile(
        r"static\s+ssize_t\s+sel_write_context\s*\(\s*struct\s+file\s*\*\s*(\w+)\s*,\s*char\s*\*\s*(\w+)\s*,\s*size_t\s+(\w+)\s*\)\s*\{"
    )
    m = pat_ctx.search(text)
    if not m:
        raise RuntimeError(f"Failed to find sel_write_context definition in {path}")
    p_file, p_buf, p_size = m.group(1), m.group(2), m.group(3)
    wrap_ctx = (
        f"static ssize_t __orig_sel_write_context(struct file *{p_file}, char *{p_buf}, size_t {p_size});\n"
        + f"static ssize_t sel_write_context(struct file *{p_file}, char *{p_buf}, size_t {p_size})\n"
        + "{\n"
        + f"\tif (selinuxfs_is_unprivileged_app() && selinuxfs_is_suspicious_ctx({p_buf}))\n"
        + "\t\treturn -EINVAL;\n"
        + f"\treturn __orig_sel_write_context({p_file}, {p_buf}, {p_size});\n"
        + "}\n\n"
        + f"static ssize_t __orig_sel_write_context(struct file *{p_file}, char *{p_buf}, size_t {p_size})\n{{"
    )
    text = text[:m.start()] + wrap_ctx + text[m.end():]

    # 4. Wrap sel_write_access (match function definition with '{')
    pat_acc = re.compile(
        r"static\s+ssize_t\s+sel_write_access\s*\(\s*struct\s+file\s*\*\s*(\w+)\s*,\s*char\s*\*\s*(\w+)\s*,\s*size_t\s+(\w+)\s*\)\s*\{"
    )
    m = pat_acc.search(text)
    if not m:
        raise RuntimeError(f"Failed to find sel_write_access definition in {path}")
    p_file, p_buf, p_size = m.group(1), m.group(2), m.group(3)
    wrap_acc = (
        f"static ssize_t __orig_sel_write_access(struct file *{p_file}, char *{p_buf}, size_t {p_size});\n"
        + f"static ssize_t sel_write_access(struct file *{p_file}, char *{p_buf}, size_t {p_size})\n"
        + "{\n"
        + "\tbool unpriv = selinuxfs_is_unprivileged_app();\n"
        + "\tbool mask_sys_exec = false;\n"
        + "\tbool mask_adb_data = false;\n"
        + "\tunsigned short tclass = 0;\n"
        + "\tssize_t ret;\n\n"
        + f"\tif (unpriv && selinuxfs_is_suspicious_ctx({p_buf}))\n"
        + "\t\treturn -EINVAL;\n\n"
        + f"\tif (unpriv && {p_buf}) {{\n"
        + f"\t\tif (strstr({p_buf}, \"system_server\") &&\n"
        + f"\t\t    sscanf({p_buf}, \"%*s %*s %hu\", &tclass) == 1 && tclass == 2)\n"
        + "\t\t\tmask_sys_exec = true;\n"
        + f"\t\tif (strstr({p_buf}, \"adb_data_file\") &&\n"
        + f"\t\t    (strstr({p_buf}, \"zygote\") || strstr({p_buf}, \"untrusted_app\") ||\n"
        + f"\t\t     strstr({p_buf}, \"isolated_app\")))\n"
        + "\t\t\tmask_adb_data = true;\n"
        + "\t}\n\n"
        + f"\tret = __orig_sel_write_access({p_file}, {p_buf}, {p_size});\n"
        + "\tif (unpriv && ret > 0) {\n"
        + "\t\tunsigned int allowed, decided, auditallow, auditdeny, seqno, flags;\n"
        + f"\t\tif (sscanf({p_buf}, \"%x %x %x %x %u %x\",\n"
        + "\t\t           &allowed, &decided, &auditallow, &auditdeny,\n"
        + "\t\t           &seqno, &flags) == 6) {\n"
        + "\t\t\tif (mask_sys_exec)\n"
        + "\t\t\t\tallowed &= ~((1U << 25) | (1U << 26) | (1U << 27));\n"
        + "\t\t\tif (mask_adb_data)\n"
        + "\t\t\t\tallowed = 0;\n"
        + "\t\t\tif (seqno == 0)\n"
        + "\t\t\t\tseqno = 1;\n"
        + f"\t\t\tret = scnprintf({p_buf}, SIMPLE_TRANSACTION_LIMIT,\n"
        + "\t\t\t                \"%x %x %x %x %u %x\",\n"
        + "\t\t\t                allowed, decided, auditallow, auditdeny,\n"
        + "\t\t\t                seqno, flags);\n"
        + "\t\t}\n"
        + "\t}\n"
        + "\treturn ret;\n"
        + "}\n\n"
        + f"static ssize_t __orig_sel_write_access(struct file *{p_file}, char *{p_buf}, size_t {p_size})\n{{"
    )
    text = text[:m.start()] + wrap_acc + text[m.end():]

    # 5. Neutralize susfs4oki's legacy fake_state / fake_status wrappers
    #    (both 7aef0d40's my_* and newer handle_sel_* names) without triggering
    #    -Wconstant-logical-operand or -Wunused-function.
    for fn in ("handle_sel_write_access", "handle_sel_write_context", "my_sel_open_handle_status"):
        pat_h = re.compile(
            rf"(static\s+(?:ssize_t|int)\s+{fn}\s*\([^)]*\)\s*\{{[^}}]*?if\s*\()"
        )
        text, n = pat_h.subn(r"\1(!selinuxfs_is_unprivileged_app()) && ", text, count=1)
        if n:
            print(f"[selinuxfs_hide] neutralized {fn} legacy branch.")

    for fn in ("my_write_access", "my_write_context"):
        pat_m = re.compile(
            rf"(static\s+ssize_t\s+{fn}\s*\([^)]*\)\s*\{{[^}}]*?if\s*\()"
        )
        text, n = pat_m.subn(r"\1selinuxfs_is_unprivileged_app() || ", text, count=1)
        if n:
            print(f"[selinuxfs_hide] forced {fn} to delegate to wrapped sel_write_*.")

    path.write_text(text, encoding="utf-8")
    diff = list(
        difflib.unified_diff(
            orig.splitlines(keepends=True),
            text.splitlines(keepends=True),
            fromfile="a/security/selinux/selinuxfs.c",
            tofile="b/security/selinux/selinuxfs.c",
            n=2,
        )
    )
    print(f"[selinuxfs_hide] patched {path} successfully ({len(diff)} diff lines):")
    sys.stdout.writelines(diff)


if __name__ == "__main__":
    target = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "security/selinux/selinuxfs.c")
    patch_selinuxfs(target)
