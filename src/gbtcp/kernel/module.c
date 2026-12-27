// SPDX-License-Identifier: LGPL-2.1-only

#include <dlfcn.h>

#include <gbtcp/common/api.h>
#include <gbtcp/common/vector.h>
#include <gbtcp/common/inet.h>
#include <gbtcp/kernel/module.h>
#include <gbtcp/kernel/worker.h>

#include <gbtcp/kernel/gbtcp.pb-c.h>

#define gt_warning(...) \
	gt_logger_warning(gt_get_logger(gt_kernel_main, infra_logger), \
			  ##__VA_ARGS__)

#define gt_module_is_inited(mod) ((mod)->mod_name[0] != '\0')

#define GT_MODULE_FOREACH(i, mod) \
	for (i = 0; i < GT_MODULE_COUNT_MAX; ++i) \
		if ((mod = &gt_super->modules[i]) && gt_module_is_inited(mod))

#define gt_dlclose(object) \
	({ \
		dlclose(object); \
		(object) = NULL; \
	})

static u8
gt_main_module_get_id(struct gt_main_module *m)
{
	return m - gt_super->modules;
}

static struct gt_process_module *
gt_process_module_get(u8 module_id)
{
	return gt_current_process.process_modules_buf + module_id;
}

static struct gt_worker_module *
gt_worker_module_get(u8 module_id)
{
	return gt_current_thread.trd_modules_buf + module_id;
}

static struct gt_main_module *
gt_main_module_find(const char *name)
{
	int i;
	struct gt_main_module *mmod;

	GT_MODULE_FOREACH(i, mmod) {
		if (!strcmp(mmod->mod_name, name)) {
			return mmod;
		}
	}

	return NULL;
}

static void
gt_module_get_path(char *path, const char *name)
{
	snprintf(path, PATH_MAX, "%s/libgbtcp-%s.so",
		 gt_super->module_directory, name);
}

static void *
gt_module_dlopen(const char *path)
{
	void *object;

	object = dlopen(path, RTLD_NOW);
	if (object == NULL) {
		gt_dbg("dlopen('%s') failed (%s)", path, dlerror());
	}
	return object;
}

static void *
gt_module_dlsym(void *object, const char *func)
{
	void *ptr;

	ptr = dlsym(object, func);
	if (ptr == NULL) {
		//gt_dbg("Failed to load module function `%s` (%s)", func,
		//       dlerror());
	}

	return ptr;
}

static void
gt_process_module_unload(struct gt_process_module *pmod)
{
	assert(pmod->pmod_refcnt > 0);
	pmod->pmod_refcnt--;
	if (pmod->pmod_refcnt > 0) {
		return;
	}

	if (pmod->pmod_bfd != NULL) {
		gt_kbfd_close(pmod->pmod_bfd);
		pmod->pmod_bfd = NULL;
	}

	if (pmod->pmod_ftable != NULL) {
		gt_kvec_free(pmod->pmod_ftable);
		pmod->module_worker_start = NULL;
		pmod->module_worker_stop = NULL;
	}

	pmod->module_init = NULL;
	pmod->module_postinit = NULL;
	pmod->module_deinit = NULL;
	pmod->module_worker_init = NULL;
	pmod->module_worker_deinit = NULL;

	gt_dlclose(pmod->pmod_object);
}

static struct gt_process_module *
gt_process_module_load(u8 module_id, const char *name)
{
	char buf[GT_WORKER_FUNC_NAME_MAX], path[PATH_MAX];
	void *obj;
	struct gt_process_module *pmod;

	pmod = gt_process_module_get(module_id);
	pmod->pmod_refcnt++;

	if (pmod->pmod_refcnt == 1) {
		gt_module_get_path(path, name);
		pmod->pmod_object = gt_module_dlopen(path);
		if (pmod->pmod_object == NULL) {
			pmod->pmod_refcnt--;
			return NULL;
		}
		obj = pmod->pmod_object;

		gt_kbfd_open(&pmod->pmod_bfd, path, GT_BFD_SHARED_LIBRARY);

		snprintf(buf, sizeof(buf), "gt_%s_module_init", name);
		pmod->module_init = gt_module_dlsym(obj, buf);
		if (pmod->module_init == NULL) {
			gt_process_module_unload(pmod);
			return NULL;
		}

		snprintf(buf, sizeof(buf), "gt_%s_module_postinit", name);
		pmod->module_postinit = gt_module_dlsym(obj, buf);

		snprintf(buf, sizeof(buf), "gt_%s_module_deinit", name);
		pmod->module_deinit = gt_module_dlsym(obj, buf);

		snprintf(buf, sizeof(buf), "gt_%s_module_worker_init", name);
		pmod->module_worker_init = gt_module_dlsym(obj, buf);

		snprintf(buf, sizeof(buf), "gt_%s_module_worker_deinit", name);
		pmod->module_worker_deinit = gt_module_dlsym(obj, buf);
	}

	return pmod;
}

void
gt_set_module_directory(void)
{
	size_t len;
	char *tmp, *dir;
	char path[PATH_MAX];

	dir = gt_get_executable_path(path, sizeof(path));
	assert(dir != NULL);
	tmp = (char *)gt_basename(dir);

	*(tmp - 1) = '\0';

	len = strlen(dir);
	gt_super->module_directory = gt_kmalloc(len + 1, 0);
	memcpy(gt_super->module_directory, dir, len + 1);
}

int
gt_main_module_load(const char *name)
{
	int i, rc, slot;
	struct gt_main_module *mod;
	struct gt_process_module *pmod;

	slot = -1;
	for (i = 0; i < GT_MODULE_COUNT_MAX; ++i) {
		mod = gt_super->modules + i;
		if (!gt_module_is_inited(mod)) {
			if (slot < 0) {
				slot = i;
			}
		} else if (!strcmp(mod->mod_name, name)) {
			return -EEXIST;
		}
	}

	if (slot < 0) {
		return -ENOMEM;
	}

	mod = gt_super->modules + slot;

	assert(gt_vec_size(mod->mod_ftable) == 0);

	pmod = gt_process_module_load(slot, name);
	if (pmod == NULL) {
		return -ESRCH;
	}

	rc = (*pmod->module_init)(slot, &mod->mod_user);
	if (rc) {
		gt_process_module_unload(pmod);
		return rc;
	}

	gt_strzcpy(mod->mod_name, name, sizeof(mod->mod_name));
	GT_DLIST_INSERT_TAIL(&gt_super->module_head, mod, mod_list);

	return 0;
}

int
gt_main_module_postinit(const char *name)
{
	u8 module_id;
	struct gt_main_module *mod;
	struct gt_process_module *pmod;

	mod = gt_main_module_find(name);
	if (mod == NULL) {
		return -ESRCH;
	}

	module_id = gt_main_module_get_id(mod);
	pmod = gt_process_module_get(module_id);
	if (pmod->module_postinit == NULL) {
		return 0;
	}
	return (*pmod->module_postinit)(mod);
}

static void
gt__main_module_unload(struct gt_main_module *mod)
{
	u8 module_id;
	struct gt_process_module *pmod;

	module_id = gt_main_module_get_id(mod);
	pmod = gt_process_module_get(module_id);
	if (pmod->module_deinit != NULL) {
		(*pmod->module_deinit)(mod->mod_user);
	}

	GT_DLIST_REMOVE(mod, mod_list);

	gt_kvec_free(mod->mod_ftable);

	gt_process_module_unload(pmod);

	mod->mod_name[0] = '\0';
}

int
gt_main_module_unload(const char *name)
{
	struct gt_main_module *mod;

	mod = gt_main_module_find(name);
	if (mod == NULL) {
		return -ESRCH;
	}

	gt__main_module_unload(mod);

	return 0;
}

void
gt_main_modules_unload(void)
{
	struct gt_main_module *mod, *tmp;

	GT_DLIST_FOREACH_REVERSE_SAFE(mod, &gt_super->module_head, mod_list,
				      tmp) {
		gt__main_module_unload(mod);
	}
}

int
gt_main_module_worker_init(const char *name, struct gt_worker *w)
{
	u8 module_id;
	struct gt_main_module *mod;
	struct gt_process_module *pmod;
	struct gt_api_conn *cp;

	mod = gt_main_module_find(name);
	if (mod == NULL) {
		return -ESRCH;
	}
	module_id = gt_main_module_get_id(mod);
	pmod = gt_process_module_get(module_id);
	if (pmod->module_worker_init == NULL) {
		return 0;
	}
	cp = gt_main_thread.workers[w->wrk_index].mwrk_conn;
	return (*pmod->module_worker_init)(w, w->wrk_pid, w->wrk_tid, cp);
}

int
gt_main_modules_worker_init(struct gt_worker *s, u32 pid, u32 tid,
			    struct gt_api_conn *cp)
{
	int rc;
	u8 module_id;
	struct gt_main_module *mod, *prev;
	struct gt_process_module *pmod;

	GT_DLIST_FOREACH(mod, &gt_super->module_head, mod_list) {
		module_id = gt_main_module_get_id(mod);
		pmod = gt_process_module_get(module_id);
		if (pmod->module_worker_init == NULL) {
			continue;
		}
		rc = (*pmod->module_worker_init)(s, pid, tid, cp);
		if (rc) {
			for (prev = GT_DLIST_PREV(mod, mod_list);
			     &prev->mod_list != &gt_super->module_head;
			     prev = GT_DLIST_PREV(prev, mod_list)) {
				module_id = gt_main_module_get_id(prev);
				pmod = gt_process_module_get(module_id);
				if (pmod->module_worker_deinit != NULL) {
					(*pmod->module_worker_deinit)(
						s->wrk_index);
				}
			}
			return rc;
		}
	}

	return 0;
}

void
gt_main_modules_worker_deinit(struct gt_worker *s)
{
	u8 module_id;
	struct gt_main_module *mod;
	struct gt_process_module *pmod;

	GT_DLIST_FOREACH_REVERSE(mod, &gt_super->module_head, mod_list) {
		module_id = gt_main_module_get_id(mod);
		pmod = gt_process_module_get(module_id);
		if (pmod->module_worker_deinit != NULL) {
			(*pmod->module_worker_deinit)(s->wrk_index);
		}
	}
}

static int
gt_process_module_load_ftable(struct gt_main_module *mod,
			      struct gt_process_module *pmod)
{
	int i, n, rc;
	char buf[GT_WORKER_FUNC_NAME_MAX];
	void *obj;

	obj = pmod->pmod_object;

	snprintf(buf, sizeof(buf), "gt_%s_module_worker_start", mod->mod_name);
	pmod->module_worker_start = gt_module_dlsym(obj, buf);

	snprintf(buf, sizeof(buf), "gt_%s_module_worker_stop", mod->mod_name);
	pmod->module_worker_stop = gt_module_dlsym(obj, buf);

	n = gt_vec_size(mod->mod_ftable);
	rc = gt_kvec_resize(pmod->pmod_ftable, n, 0);
	if (rc) {
		return rc;
	}
	for (i = 0; i < n; ++i) {
		pmod->pmod_ftable[i] = gt_module_dlsym(obj, mod->mod_ftable[i]);
		assert(pmod->pmod_ftable[i] != NULL);
	}

	return 0;
}

static int
gt__worker_module_load(struct gt_main_module *mod,
		       struct gt_worker_module *wmod)
{
	int rc;
	u8 module_id;
	struct gt_process_module *pmod;
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;

	if (wmod->wmod_pmod != NULL) {
		return 0;
	}

	module_id = gt_main_module_get_id(mod);

	pmod = gt_process_module_load(module_id, mod->mod_name);
	if (pmod == NULL) {
		return -ESRCH;
	}

	if (pmod->pmod_ftable == NULL) {
		rc = gt_process_module_load_ftable(mod, pmod);
		if (rc) {
			gt_process_module_unload(pmod);
			return rc;
		}
	}

	wmod->wmod_pmod = pmod;

	if (pmod->module_worker_start != NULL) {
		(*pmod->module_worker_start)(mod->mod_user);
	}

	GT_DLIST_INSERT_TAIL(&cur_trd->trd_module_head, wmod, wmod_list);
	cur_trd->trd_nr_modules++;

	return 0;
}

int
gt_worker_module_load(const char *name)
{
	int module_id;
	struct gt_main_module *mod;
	struct gt_worker_module *wmod;

	mod = gt_main_module_find(name);
	if (mod == NULL) {
		return -ESRCH;
	}

	module_id = gt_main_module_get_id(mod);
	wmod = gt_worker_module_get(module_id);

	return gt__worker_module_load(mod, wmod);
}

static void
gt__worker_module_unload(struct gt_worker_module *wmod)
{
	struct gt_process_module *pmod;

	pmod = wmod->wmod_pmod;
	if (pmod == NULL) {
		return;
	}

	if (pmod->module_worker_stop != NULL) {
		(*pmod->module_worker_stop)();
	}

	gt_process_module_unload(pmod);
	wmod->wmod_pmod = NULL;

	GT_DLIST_REMOVE(wmod, wmod_list);
	gt_current_thread.trd_nr_modules--;
	memset(gt_current_thread.trd_packet_node_fns, 0,
	       sizeof(gt_current_thread.trd_packet_node_fns));
}

void
gt_worker_module_unload(const char *name)
{
	u8 module_id;
	struct gt_main_module *mod;
	struct gt_worker_module *wmod;

	mod = gt_main_module_find(name);
	if (mod == NULL) {
		return;
	}

	module_id = gt_main_module_get_id(mod);
	wmod = gt_worker_module_get(module_id);
	gt__worker_module_unload(wmod);
}

void
gt_worker_modules_unload(void)
{
	struct gt_worker_module *wmod, *tmp;
	struct gt_thread *cur_trd;

	cur_trd = &gt_current_thread;
	GT_DLIST_FOREACH_REVERSE_SAFE(wmod, &cur_trd->trd_module_head,
				      wmod_list, tmp) {
		gt__worker_module_unload(wmod);
	}
}

static int
gt_api_exec_worker_module_load(struct gt_worker *wrk, const char *name)
{
	int rc;
	struct gt_api_conn *cp;
	Gt__WorkerModuleLoad *rq;
	Gt__WorkerModuleLoadReply *rp;

	cp = gt_main_thread.workers[wrk->wrk_index].mwrk_conn;
	rq = gt_api_alloc_request(cp, rq, worker_module_load);
	if (rq == NULL) {
		return -ENOMEM;
	}

	// Owned by the request message: freed via free_unpacked/gt_pbc_free.
	rq->name = gt_pbc_strdup(cp, name);

	rc = gt_kapi_exec_request(cp, rp, rq, worker_module_load,
				  GT_API_EXEC_TIMEOUT);
	if (rc == 0) {
		gt_api_free_reply(cp, rp, worker_module_load);
	}

	if (rc == 0 || rc == -ECONNRESET) {
		return 0;
	}

	gt_warning("Failed to load module `%s` in worker %u (%s)", name,
		   wrk->wrk_index, strerror(-rc));

	return rc;
}

int
gt_module_load(const char *name)
{
	int rc;
	struct gt_worker *wrk;

	rc = gt_main_module_load(name);
	if (rc) {
		return rc;
	}

	GT_WORKER_FOREACH(wrk) {
		if (!wrk->wrk_inited) {
			continue;
		}

		rc = gt_main_module_worker_init(name, wrk);
		if (rc) {
			return rc;
		}

		if (wrk->wrk_index == 0) {
			gt_worker_module_load(name);
			continue;
		}
		if (gt_main_thread.workers[wrk->wrk_index].mwrk_conn == NULL) {
			continue;
		}
		gt_api_exec_worker_module_load(wrk, name);
	}

	rc = gt_main_module_postinit(name);
	if (rc) {
		gt_warning("Failed to postinit module `%s` (%s)", name,
			   strerror(-rc));
	}
	return rc;
}

void *
gt_worker_func_get(const struct gt_worker_func *fn)
{
	struct gt_worker_module *wmod;

	assert(fn->fn_module_id < GT_MODULE_COUNT_MAX);

	wmod = gt_worker_module_get(fn->fn_module_id);
	assert(fn->fn_id < gt_vec_size(wmod->wmod_pmod->pmod_ftable));

	return wmod->wmod_pmod->pmod_ftable[fn->fn_id];
}

int
gt__worker_func_register(u8 module_id, const char *name,
			 struct gt_worker_func *fn)
{
	int i, n, rc;
	struct gt_main_module *mod;
	struct gt_process_module *pmod;

	if (module_id >= GT_MODULE_COUNT_MAX) {
		return -EINVAL;
	}
	if (strlen(name) >= GT_WORKER_FUNC_NAME_MAX) {
		return -ENAMETOOLONG;
	}

	mod = gt_super->modules + module_id;
	pmod = gt_process_module_get(module_id);

	if (gt_module_dlsym(pmod->pmod_object, name) == NULL) {
		return -ESRCH;
	}

	n = gt_vec_size(mod->mod_ftable);
	for (i = 0; i < n; ++i) {
		if (!strcmp(mod->mod_ftable[i], name)) {
			goto out;
		}
	}

	if (n >= UINT8_MAX) {
		return -ENOSPC;
	}

	rc = gt_kvec_resize(mod->mod_ftable, n + 1, 0);
	if (rc) {
		return rc;
	}

	i = n;
	gt_strzcpy(mod->mod_ftable[i], name, GT_WORKER_FUNC_NAME_MAX);

out:
	fn->fn_module_id = module_id;
	fn->fn_id = i;

	return 0;
}
