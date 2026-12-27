// SPDX-License-Identifier: LGPL-2.1-only

#include <gbtcp/common/fd.h>
#include <gbtcp/kernel/route.h>
#include <gbtcp/kernel/worker.h>

#include <gbtcp/route_monitor/route_monitor.h>

static struct gt_fd *route_monitor_event;
static int route_monitor_fd = -1;

int route_open(void);
int route_read(int, route_msg_f, void *);
int route_dump(route_msg_f, void *);

static void
route_on_msg(struct route_msg *msg, void *udata)
{
	struct route_entry route;
	struct gt_interface *ifp, *host;

	if (msg->rtm_type != ROUTE_MSG_LINK) {
		if (msg->rtm_af != AF_INET) {
			return;
		}
	}
	ifp = gt_interface_get_by_index(msg->rtm_ifindex, 0);
	if (ifp == NULL) {
		return;
	}
	switch (msg->rtm_type) {
	case ROUTE_MSG_LINK:
		if (msg->rtm_cmd == ROUTE_MSG_ADD) {
			gt_interface_set_flags(ifp, msg->rtm_link.rtml_flags);
			ifp->if_hwaddr = msg->rtm_link.rtml_hwaddr;
			// The same Linux interface
			host = ifp->if_pair;
			if (host != NULL) {
				gt_interface_set_flags(host,
						       msg->rtm_link.rtml_flags);
				host->if_hwaddr = msg->rtm_link.rtml_hwaddr;
			}
		}
		break;
	case ROUTE_MSG_ADDR:
		if (msg->rtm_cmd == ROUTE_MSG_ADD) {
			route_ifaddr_add(NULL, ifp, &msg->rtm_addr);
		} else {
			route_ifaddr_del(ifp, &msg->rtm_addr);
		}
		break;
	case ROUTE_MSG_ROUTE:
		route.rt_ifp = ifp;
		route.rt_af = msg->rtm_af;
		route.rt_pfx = msg->rtm_route.rtmr_pfx;
		route.rt_dst = msg->rtm_route.rtmr_dst;
		route.rt_via = msg->rtm_route.rtmr_via;
		if (msg->rtm_cmd == ROUTE_MSG_ADD) {
			route_add(&route);
		} else {
			gt_route_del(&route.rt_dst, route.rt_pfx);
		}
		break;
	default:
		break;
	}
}

static int
route_monitor_handler(void *udata, short revent)
{
	route_read(route_monitor_fd, route_on_msg, NULL);
	return 0;
}

static void
route_monitor_stop(void)
{
	if (route_monitor_fd != -1) {
		gt_sys_close(gt_route_logger(), route_monitor_fd);
		route_monitor_fd = -1;
	}
	if (route_monitor_event != NULL) {
		gt_fd_del(&gt_current_thread.trd_fd_context,
			  route_monitor_event);
		route_monitor_event = NULL;
	}
}

static int
route_monitor_start(void)
{
	int rc;

	if (route_monitor_fd != -1) {
		return -EALREADY;
	}
	rc = route_open();
	if (rc < 0) {
		return rc;
	}
	route_monitor_fd = rc;
	rc = gt_sys_fcntl_setfl_nonblock(gt_route_logger(), route_monitor_fd,
					 NULL);
	if (rc < 0) {
		goto err;
	}
	rc = gt_fd_add(&gt_current_thread.trd_fd_context, route_monitor_fd,
		       NULL, route_monitor_handler, &route_monitor_event);
	if (rc) {
		goto err;
	}
	gt_fd_set(&gt_current_thread.trd_fd_context, route_monitor_event,
		  POLLIN);
	route_dump(route_on_msg, NULL);
	return 0;
err:
	route_monitor_stop();
	return rc;
}

static void
gt_route_monitor_on_dev(u8 is_add, struct gt_interface *ifp)
{
	if (is_add && route_monitor_fd != -1) {
		// TODO: Delete old routes
		route_dump(route_on_msg, NULL);
	}
}

static struct gt_interface_notify route_monitor_notify = {
	.ifn_fn = gt_route_monitor_on_dev,
};

// Nothing of this module lives in shared memory: the monitor is one fd
// polled by the controller's own event loop, so there is no user object for
// the workers to be handed, and no worker entry points at all. A worker
// that loads the module gets the code and nothing else.
int
gt_route_monitor_module_init(u8 module_id, void **puser)
{
	int rc;

	rc = route_monitor_start();
	if (rc) {
		return rc;
	}

	// Registered after the monitor is up, so a failed start leaves
	// nothing behind to take back off.
	gt_interface_notify_add(&route_monitor_notify);

	*puser = NULL;
	return 0;
}

void
gt_route_monitor_module_deinit(void *user)
{
	gt_interface_notify_del(&route_monitor_notify);
	route_monitor_stop();
}
