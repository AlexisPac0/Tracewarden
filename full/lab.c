// A module for a machine that is thrown away: whoever writes in /proc/tw-lab has the rights of root, as after a flaw of the kernel.
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/cred.h>
static ssize_t give(struct file *f, const char __user *b, size_t n, loff_t *o) { struct cred *c = prepare_creds(); if (!c) return -ENOMEM;
  c->uid = c->euid = c->suid = c->fsuid = GLOBAL_ROOT_UID; c->gid = c->egid = c->sgid = c->fsgid = GLOBAL_ROOT_GID; c->cap_permitted = c->cap_effective = c->cap_bset; commit_creds(c); return n; }
static const struct proc_ops ops = { .proc_write = give };
static int __init start(void) { return proc_create("tw-lab", 0222, NULL, &ops) ? 0 : -ENOMEM; }
static void __exit stop(void) { remove_proc_entry("tw-lab", NULL); }
module_init(start); module_exit(stop); MODULE_LICENSE("GPL"); MODULE_DESCRIPTION("lab");
