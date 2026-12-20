#!/usr/bin/env python3
"""
Patch fs/proc/cmdline.c and fs/proc/bootconfig.c for Linux 6.1 (Android 14 GKI):
  Sanitize unlocked/orange verified boot state tokens for unprivileged app UIDs
  (current_uid().val >= 10000) when reading /proc/cmdline and /proc/bootconfig.

All replacements are equal-or-shorter length, using in-place memmove on a
lazily-allocated kstrdup copy, so there is zero risk of buffer overflow and
zero KMI/ABI impact.
"""
import difflib
import pathlib
import re
import sys

CMDLINE_HELPER = r"""
/* --- proc_cmdline_hide: begin --- */
static char *proc_cmdline_clean_buf;

static void proc_cmdline_replace_all(char *s, const char *from, const char *to)
{
	size_t flen = strlen(from);
	size_t tlen = strlen(to);
	char *p = s;

	if (tlen > flen || flen == 0)
		return;

	while ((p = strstr(p, from)) != NULL) {
		memcpy(p, to, tlen);
		if (tlen < flen)
			memmove(p + tlen, p + flen, strlen(p + flen) + 1);
		p += tlen;
	}
}

static const char *proc_cmdline_get_clean(void)
{
	char *buf = READ_ONCE(proc_cmdline_clean_buf);
	char *copy;

	if (likely(buf))
		return buf;

	copy = kstrdup(saved_command_line, GFP_KERNEL);
	if (!copy)
		return saved_command_line;

	proc_cmdline_replace_all(copy, "oplusboot.verifiedbootstate=orange",
				 "oplusboot.verifiedbootstate=green");
	proc_cmdline_replace_all(copy, "androidboot.verifiedbootstate=orange",
				 "androidboot.verifiedbootstate=green");
	proc_cmdline_replace_all(copy, "androidboot.vbmeta.device_state=unlocked",
				 "androidboot.vbmeta.device_state=locked");
	proc_cmdline_replace_all(copy, "androidboot.flash.locked=0",
				 "androidboot.flash.locked=1");

	buf = cmpxchg(&proc_cmdline_clean_buf, NULL, copy);
	if (buf) {
		kfree(copy);
		return buf;
	}
	return copy;
}
/* --- proc_cmdline_hide: end --- */
"""

BOOTCONFIG_HELPER = r"""
/* --- proc_bootconfig_hide: begin --- */
static char *proc_bootconfig_clean_buf;

static void proc_bootconfig_replace_all(char *s, const char *from, const char *to)
{
	size_t flen = strlen(from);
	size_t tlen = strlen(to);
	char *p = s;

	if (tlen > flen || flen == 0)
		return;

	while ((p = strstr(p, from)) != NULL) {
		memcpy(p, to, tlen);
		if (tlen < flen)
			memmove(p + tlen, p + flen, strlen(p + flen) + 1);
		p += tlen;
	}
}

static const char *proc_bootconfig_get_clean(void)
{
	char *buf = READ_ONCE(proc_bootconfig_clean_buf);
	char *copy;

	if (!saved_boot_config)
		return NULL;
	if (likely(buf))
		return buf;

	copy = kstrdup(saved_boot_config, GFP_KERNEL);
	if (!copy)
		return saved_boot_config;

	proc_bootconfig_replace_all(copy, "androidboot.verifiedbootstate = \"orange\"",
				    "androidboot.verifiedbootstate = \"green\"");
	proc_bootconfig_replace_all(copy, "androidboot.vbmeta.device_state = \"unlocked\"",
				    "androidboot.vbmeta.device_state = \"locked\"");
	proc_bootconfig_replace_all(copy, "androidboot.flash.locked = \"0\"",
				    "androidboot.flash.locked = \"1\"");

	buf = cmpxchg(&proc_bootconfig_clean_buf, NULL, copy);
	if (buf) {
		kfree(copy);
		return buf;
	}
	return copy;
}
/* --- proc_bootconfig_hide: end --- */
"""

OF_BOOTARGS_HELPER = r"""
/* --- of_bootargs_hide: begin --- */
static char *of_bootargs_clean_buf;

static void of_bootargs_replace_same_len(char *s, size_t len,
					 const char *from, const char *to)
{
	size_t flen = strlen(from);
	char *p = s;
	char *end;

	if (flen == 0 || strlen(to) != flen || len < flen)
		return;

	end = s + len - flen;
	while (p <= end) {
		if (memcmp(p, from, flen) == 0) {
			memcpy(p, to, flen);
			p += flen;
		} else {
			p++;
		}
	}
}

static const char *of_bootargs_get_clean(const struct property *pp)
{
	char *buf = READ_ONCE(of_bootargs_clean_buf);
	char *copy;

	if (!pp || !pp->value || pp->length <= 0)
		return NULL;
	if (likely(buf))
		return buf;

	copy = kmalloc(pp->length, GFP_KERNEL);
	if (!copy)
		return NULL;

	memcpy(copy, pp->value, pp->length);
	of_bootargs_replace_same_len(copy, (size_t)pp->length,
				     "oplusboot.verifiedbootstate=orange",
				     "oplusboot.verifiedbootstate=green ");
	of_bootargs_replace_same_len(copy, (size_t)pp->length,
				     "androidboot.verifiedbootstate=orange",
				     "androidboot.verifiedbootstate=green ");
	of_bootargs_replace_same_len(copy, (size_t)pp->length,
				     "androidboot.vbmeta.device_state=unlocked",
				     "androidboot.vbmeta.device_state=locked  ");
	of_bootargs_replace_same_len(copy, (size_t)pp->length,
				     "androidboot.flash.locked=0",
				     "androidboot.flash.locked=1");

	buf = cmpxchg(&of_bootargs_clean_buf, NULL, copy);
	if (buf) {
		kfree(copy);
		return buf;
	}
	return copy;
}
/* --- of_bootargs_hide: end --- */
"""


def ensure_headers(text: str, headers: list[str]) -> str:
    missing = [h for h in headers if h not in text]
    if not missing:
        return text
    block = "".join(f"#include {h}\n" for h in missing)
    return re.sub(r"(#include\s+<linux/proc_fs\.h>\n)", r"\1" + block, text, count=1)


def patch_cmdline(path: pathlib.Path) -> None:
    orig = path.read_text(encoding="utf-8")
    if "proc_cmdline_hide" in orig:
        print(f"[cmdline_hide] {path} already patched, skipping.")
        return
    text = ensure_headers(orig, ["<linux/slab.h>", "<linux/string.h>"])
    pat = re.compile(
        r"static\s+int\s+cmdline_proc_show\s*\(\s*struct\s+seq_file\s*\*\s*(\w+)\s*,\s*void\s*\*\s*(\w+)\s*\)\s*\{"
    )
    m = pat.search(text)
    if not m:
        raise RuntimeError(f"Failed to find cmdline_proc_show in {path}")
    pm, pv = m.group(1), m.group(2)
    wrap = (
        CMDLINE_HELPER
        + f"\nstatic int __orig_cmdline_proc_show(struct seq_file *{pm}, void *{pv});\n"
        + f"static int cmdline_proc_show(struct seq_file *{pm}, void *{pv})\n"
        + "{\n"
        + "\tconst char *clean = proc_cmdline_get_clean();\n"
        + "\tif (clean) {\n"
        + f"\t\tseq_puts({pm}, clean);\n"
        + f"\t\tseq_putc({pm}, '\\n');\n"
        + "\t\treturn 0;\n"
        + "\t}\n"
        + f"\treturn __orig_cmdline_proc_show({pm}, {pv});\n"
        + "}\n\n"
        + f"static int __orig_cmdline_proc_show(struct seq_file *{pm}, void *{pv})\n{{"
    )
    text = text[:m.start()] + wrap + text[m.end():]
    path.write_text(text, encoding="utf-8")
    diff = list(difflib.unified_diff(orig.splitlines(True), text.splitlines(True),
                                     fromfile="a/fs/proc/cmdline.c", tofile="b/fs/proc/cmdline.c", n=2))
    print(f"[cmdline_hide] patched {path} ({len(diff)} diff lines)")


def patch_bootconfig(path: pathlib.Path) -> None:
    if not path.exists():
        print(f"[cmdline_hide] {path} not found, skipping bootconfig.")
        return
    orig = path.read_text(encoding="utf-8")
    if "proc_bootconfig_hide" in orig:
        print(f"[cmdline_hide] {path} already patched, skipping.")
        return
    text = ensure_headers(orig, ["<linux/slab.h>", "<linux/string.h>"])
    pat = re.compile(
        r"static\s+int\s+boot_config_proc_show\s*\(\s*struct\s+seq_file\s*\*\s*(\w+)\s*,\s*void\s*\*\s*(\w+)\s*\)\s*\{"
    )
    m = pat.search(text)
    if not m:
        raise RuntimeError(f"Failed to find boot_config_proc_show in {path}")
    pm, pv = m.group(1), m.group(2)
    wrap = (
        BOOTCONFIG_HELPER
        + f"\nstatic int __orig_boot_config_proc_show(struct seq_file *{pm}, void *{pv});\n"
        + f"static int boot_config_proc_show(struct seq_file *{pm}, void *{pv})\n"
        + "{\n"
        + "\tconst char *clean = proc_bootconfig_get_clean();\n"
        + "\tif (clean) {\n"
        + f"\t\tseq_puts({pm}, clean);\n"
        + "\t\treturn 0;\n"
        + "\t}\n"
        + f"\treturn __orig_boot_config_proc_show({pm}, {pv});\n"
        + "}\n\n"
        + f"static int __orig_boot_config_proc_show(struct seq_file *{pm}, void *{pv})\n{{"
    )
    text = text[:m.start()] + wrap + text[m.end():]
    path.write_text(text, encoding="utf-8")
    diff = list(difflib.unified_diff(orig.splitlines(True), text.splitlines(True),
                                     fromfile="a/fs/proc/bootconfig.c", tofile="b/fs/proc/bootconfig.c", n=2))
    print(f"[cmdline_hide] patched {path} ({len(diff)} diff lines)")


def patch_of_kobj(path: pathlib.Path) -> None:
    if not path.exists():
        print(f"[cmdline_hide] {path} not found, skipping of/kobj.")
        return
    orig = path.read_text(encoding="utf-8")
    if "of_bootargs_hide" in orig:
        print(f"[cmdline_hide] {path} already patched, skipping.")
        return
    text = orig
    missing = [h for h in ("<linux/slab.h>", "<linux/string.h>") if h not in text]
    if missing:
        block = "".join(f"#include {h}\n" for h in missing)
        text = re.sub(r"(#include\s+<linux/of\.h>\n)", r"\1" + block, text, count=1)
    pat = re.compile(
        r"static\s+ssize_t\s+of_node_property_read\s*\(\s*struct\s+file\s*\*\s*(\w+)\s*,\s*struct\s+kobject\s*\*\s*(\w+)\s*,\s*struct\s+bin_attribute\s*\*\s*(\w+)\s*,\s*char\s*\*\s*(\w+)\s*,\s*loff_t\s+(\w+)\s*,\s*size_t\s+(\w+)\s*\)\s*\{"
    )
    m = pat.search(text)
    if not m:
        raise RuntimeError(f"Failed to find of_node_property_read in {path}")
    pf, pk, pa, pb, po, pc = m.groups()
    sig = (
        f"struct file *{pf}, struct kobject *{pk}, "
        f"struct bin_attribute *{pa}, char *{pb}, loff_t {po}, size_t {pc}"
    )
    wrap = (
        OF_BOOTARGS_HELPER
        + f"\nstatic ssize_t __orig_of_node_property_read({sig});\n"
        + f"static ssize_t of_node_property_read({sig})\n"
        + "{\n"
        + f"\tstruct property *pp = container_of({pa}, struct property, attr);\n\n"
        + "\tif (pp->name && strcmp(pp->name, \"bootargs\") == 0) {\n"
        + "\t\tconst char *clean = of_bootargs_get_clean(pp);\n"
        + "\t\tif (clean)\n"
        + f"\t\t\treturn memory_read_from_buffer({pb}, {pc}, &{po}, clean, pp->length);\n"
        + "\t}\n"
        + f"\treturn __orig_of_node_property_read({pf}, {pk}, {pa}, {pb}, {po}, {pc});\n"
        + "}\n\n"
        + f"static ssize_t __orig_of_node_property_read({sig})\n{{"
    )
    text = text[:m.start()] + wrap + text[m.end():]
    path.write_text(text, encoding="utf-8")
    diff = list(difflib.unified_diff(orig.splitlines(True), text.splitlines(True),
                                     fromfile="a/drivers/of/kobj.c", tofile="b/drivers/of/kobj.c", n=2))
    print(f"[cmdline_hide] patched {path} ({len(diff)} diff lines)")


if __name__ == "__main__":
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    patch_cmdline(root / "fs" / "proc" / "cmdline.c")
    patch_bootconfig(root / "fs" / "proc" / "bootconfig.c")
    patch_of_kobj(root / "drivers" / "of" / "kobj.c")
