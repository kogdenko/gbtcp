protos += 'api'
protos += 'inet'
protos += 'ip'
protos += 'gbtcp'

foreach proto : protos
	gen += custom_target(proto + '_pb',
		input: proto + '.proto',
		output: [proto + '.pb-c.h', proto + '.pb-c.c'],
		command: protoc_cmd,
	)
endforeach

sources += 'kernel.c'
sources += 'module.c'
sources += 'node.c'
sources += 'pid.c'
sources += 'route.c'
sources += 'worker.c'
sources += 'arp.c'
sources += 'subr.c'
sources += 'rcu.c'
sources += 'interface.c'
sources += 'handoff.c'

if platform == 'linux'
	sources += 'netlink.c'
endif

#elif platform == 'freebsd'
#    ldflags.append('-lexecinfo')
#    ldflags.append('-lutil')
#else
#	error('Unsupported platform: ', platform)
#endif

link_args += '-Wl,-Bsymbolic-functions'
