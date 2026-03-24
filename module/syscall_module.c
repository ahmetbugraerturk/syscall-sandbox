#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/uaccess.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/slab.h>


// Lock to protect both lists  (adviced by chatGPT to avoid deadlocks)
static DEFINE_MUTEX(sandbox_lock);

MODULE_LICENSE("GPL");
// One linked-list node for blocked syscall numbers 
//I would however, would go for maps normally, but the pdf says lists, so I will implement lists
struct syscall_node {
    int nr;
    struct list_head list;
};
//we need another struct for pid. why? tracked_pids list stores elements,
//each element, needs a type
//linked list in a way.
struct pid_node {
    pid_t pid;
    struct list_head list;
};
// The actual lists (starting empty)
static LIST_HEAD(blocked_syscalls);
static LIST_HEAD(tracked_pids);

//now, I need to add show-open-write:


//show --> which pids are tracked, blocked etc.
//write --> to add + remove the tracked blocked list
// and open, is as far as I can get from the documentation, is like a warmup
//when I call syscall_sandbox, kernel calls proc open first. Setup basically
static int sandbox_proc_show(struct seq_file *m, void *v)
{
    struct pid_node *pn;
    struct syscall_node *sn;
    int pid_count = 0;
    int sc_count = 0;

    mutex_lock(&sandbox_lock);

    list_for_each_entry(pn, &tracked_pids, list)
        pid_count++;

    list_for_each_entry(sn, &blocked_syscalls, list)
        sc_count++;

    seq_puts(m, "BPF map: not attached\n");
    seq_printf(m, "Tracked PIDs (%d):\n", pid_count);
    list_for_each_entry(pn, &tracked_pids, list)
        seq_printf(m, "%d\n", pn->pid);

    seq_printf(m, "Blocked syscalls (%d):\n", sc_count);
    list_for_each_entry(sn, &blocked_syscalls, list)
        seq_printf(m, "%d\n", sn->nr);

    mutex_unlock(&sandbox_lock);
    return 0;
}
static int sandbox_proc_open(struct inode *inode, struct file *file)
{
    return single_open(file, sandbox_proc_show, NULL);
}
//I will add a clear, in my write fucntion, if input is clear, I will remove all syscall entries from blocked_syscalls!
// and also of course add logic here to add/remove entries from the lists based on the input, but I will do that later, for now, I just want to have a working module with procfs entry
static ssize_t sandbox_proc_write(struct file *file, const char __user *ubuf,
                                  size_t count, loff_t *ppos)
{
    char buf[64];
    size_t len;
    struct syscall_node *sn, *tmp;

    if (count == 0)
        return 0;

    len = min(count, sizeof(buf) - 1);
    if (copy_from_user(buf, ubuf, len))
        return -EFAULT;

    buf[len] = '\0';
    if (len > 0 && buf[len - 1] == '\n')
        buf[len - 1] = '\0';

    if (strcmp(buf, "clear") == 0) {
        mutex_lock(&sandbox_lock);
        list_for_each_entry_safe(sn, tmp, &blocked_syscalls, list) {
            list_del(&sn->list);
            kfree(sn);
        }
        mutex_unlock(&sandbox_lock);
        return count;
    }
    if (buf[0] == '+') {
        int nr;
        struct syscall_node *cur;
        struct syscall_node *new_node;

        if (kstrtoint(buf + 1, 10, &nr) < 0)
            return -EINVAL;

        mutex_lock(&sandbox_lock);

        list_for_each_entry(cur, &blocked_syscalls, list) {
            if (cur->nr == nr) {
                mutex_unlock(&sandbox_lock);
                return count; /* already exists, treat as success */
            }
        }

        new_node = kmalloc(sizeof(*new_node), GFP_KERNEL);
        if (!new_node) {
            mutex_unlock(&sandbox_lock);
            return -ENOMEM;
        }

        new_node->nr = nr;
        INIT_LIST_HEAD(&new_node->list);
        list_add_tail(&new_node->list, &blocked_syscalls);

        mutex_unlock(&sandbox_lock);
        return count;
    }
    if (buf[0] == '-') {
        int nr;
        struct syscall_node *cur, *tmp;

        if (kstrtoint(buf + 1, 10, &nr) < 0)
            return -EINVAL;

        mutex_lock(&sandbox_lock);

        list_for_each_entry_safe(cur, tmp, &blocked_syscalls, list) {
            if (cur->nr == nr) {
                list_del(&cur->list);
                kfree(cur);
                mutex_unlock(&sandbox_lock);
                return count;
            }
        }

        mutex_unlock(&sandbox_lock);
        return count; /* not found: still treat as success */
    }
    if (strncmp(buf, "register ", 9) == 0) {
        int pid_val;
        struct pid_node *cur;
        struct pid_node *new_node;

        if (kstrtoint(buf + 9, 10, &pid_val) < 0 || pid_val <= 0)
            return -EINVAL;

        mutex_lock(&sandbox_lock);

        list_for_each_entry(cur, &tracked_pids, list) {
            if (cur->pid == pid_val) {
                mutex_unlock(&sandbox_lock);
                return count; /* already exists */
            }
        }

        new_node = kmalloc(sizeof(*new_node), GFP_KERNEL);
        if (!new_node) {
            mutex_unlock(&sandbox_lock);
            return -ENOMEM;
        }

        new_node->pid = pid_val;
        INIT_LIST_HEAD(&new_node->list);
        list_add_tail(&new_node->list, &tracked_pids);

        mutex_unlock(&sandbox_lock);
        return count;
    }

    return -EINVAL;
}

//table:
static const struct proc_ops sandbox_proc_ops = {
    .proc_open = sandbox_proc_open,
    .proc_read = seq_read,
    .proc_write = sandbox_proc_write,
    .proc_lseek = seq_lseek,
    .proc_release = single_release,
};




/* Pointer to /proc entry */
static struct proc_dir_entry *sandbox_proc_entry;

static int __init sandbox_init(void)
{
    sandbox_proc_entry = proc_create("syscall_sandbox", 0666, NULL, &sandbox_proc_ops);
    if (!sandbox_proc_entry) {
        return -ENOMEM;
    }
    
    pr_info("sandbox: loaded\n");
    return 0;
}
//The last commit doesnt have cleanup, could result with leakage. Fixing now...
static void __exit sandbox_exit(void)
{
    struct syscall_node *sn, *sn_tmp;
    struct pid_node *pn, *pn_tmp;

    mutex_lock(&sandbox_lock);
    list_for_each_entry_safe(sn, sn_tmp, &blocked_syscalls, list) {
        list_del(&sn->list);
        kfree(sn);
    }
    list_for_each_entry_safe(pn, pn_tmp, &tracked_pids, list) {
        list_del(&pn->list);
        kfree(pn);
    }
    mutex_unlock(&sandbox_lock);

    if (sandbox_proc_entry) {
        proc_remove(sandbox_proc_entry);
    }
    pr_info("sandbox: unloaded\n");
}

module_init(sandbox_init);
module_exit(sandbox_exit);
