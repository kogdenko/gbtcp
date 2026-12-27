sources += 'route_monitor.c'

deps += 'kernel'

if platform == 'linux'
	#sources += 'src/gbtcp/route_monitor/linux/netlink.c'
elif platform == 'freebsd'
	sources += 'freebsd/route.c'
endif
