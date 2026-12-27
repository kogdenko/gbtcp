// SPDX-License-Identifier: LGPL-2.1-only

#ifndef GBTCP_MODULE_H
#define GBTCP_MODULE_H

#include <gbtcp/common/list.h>

#define GT_WORKER_FUNC_NAME_MAX 48
#define GT_MODULE_NAME_MAX 16
#define GT_MODULE_COUNT_MAX 128

// Process-portable reference to a module function. The controller stores
// (module_id, fn_id); the worker turns it back into a pointer with
// gt_worker_func_get(), because the worker may live in another process where
// the controller's pointers are meaningless. Shm-resident, per-module structs
// (struct gt_kernel_main, struct gt_so_main) embed it directly.
struct gt_worker_func {
	u8 fn_module_id;
	u8 fn_id;
};

#define GT_WORKER_FUNC_REGISTER_TYPE(type, rettype, ...) \
	typedef rettype (*gt_module_##type##_f)(__VA_ARGS__);

#define GT_WORKER_FUNC_NAME(type, fn) \
	({ \
		gt_module_##type##_f gt_checked_ = (fn); \
		(void)gt_checked_; \
		#fn; \
	})

#define GT_WORKER_FUNC_REGISTER(module_id, type, fn, out) \
	gt__worker_func_register(module_id, GT_WORKER_FUNC_NAME(type, fn), out)

#define GT_WORKER_FUNC_EXEC(fn, type, ...) \
	((gt_module_##type##_f)gt_worker_func_get(fn))(__VA_ARGS__)

struct gt_ktimer;
struct gt_worker;
struct gt_api_conn;
struct gt_interface;
struct gt_packet_metadata;
struct dev_pkt;

GT_WORKER_FUNC_REGISTER_TYPE(tx, void, void)
GT_WORKER_FUNC_REGISTER_TYPE(timer, void, struct gt_ktimer *);
// See struct gt_packet_node
GT_WORKER_FUNC_REGISTER_TYPE(packet_node, int, struct dev_pkt *,
			     struct gt_packet_metadata *)

struct gt_main_module {
	char mod_name[GT_MODULE_NAME_MAX];

	struct gt_dlist mod_list;

	void *mod_user;

	char (*mod_ftable)[GT_WORKER_FUNC_NAME_MAX];
};

struct gt_worker_module {
	struct gt_dlist wmod_list;

	struct gt_process_module *wmod_pmod;
};

struct gt_process_module {
	void *pmod_object;

	int pmod_refcnt;

	int (*module_init)(u8 module_id, void **puser);
	int (*module_postinit)(void *mod);
	void (*module_deinit)(void *user);
	int (*module_worker_init)(struct gt_worker *s, int pid, int tid,
				  struct gt_api_conn *cp);
	void (*module_worker_deinit)(u32 worker_index);

	struct gt_bfd *pmod_bfd;

	void (*module_worker_start)(void *m);
	void (*module_worker_stop)(void);

	void **pmod_ftable;
};

void gt_set_module_directory(void);

int gt_main_module_load(const char *name);

int gt_main_module_postinit(const char *name);

int gt_main_module_unload(const char *name);
void gt_main_modules_unload(void);

int gt_main_module_worker_init(const char *name, struct gt_worker *w);
int gt_main_modules_worker_init(struct gt_worker *s, u32 pid, u32 tid,
				struct gt_api_conn *cp);

void gt_main_modules_worker_deinit(struct gt_worker *s);

int gt_worker_module_load(const char *name);

void gt_worker_modules_unload(void);

int gt_module_load(const char *name);

void *gt_worker_func_get(const struct gt_worker_func *fn);

int gt__worker_func_register(u8 module_id, const char *name,
			     struct gt_worker_func *fn);

#endif
