protos += 'cli'

foreach proto : protos
	gen += custom_target(proto + '_pb',
		input: proto + '.proto',
		output: [proto + '.pb-c.h', proto + '.pb-c.c'],
		command: protoc_cmd,
	)
endforeach

sources += 'allocator.c'
sources += 'api.c'
sources += 'arp.c'
sources += 'api_json.c'
sources += 'backtrace.c'
sources += 'bitset.c'
sources += 'cli.c'
sources += 'dev.c'
sources += 'fd.c'
sources += 'format.c'
sources += 'htable.c'
sources += 'inet.c'
sources += 'ip_addr.c'
sources += 'list.c'
sources += 'log.c'
sources += 'lptree.c'
sources += 'mm.c'
sources += 'ring.c'
sources += 'smp.c'
sources += 'subr.c'
sources += 'sys.c'
sources += 'timer.c'
sources += 'vector.c'

if have_xdp != 0
	sources += 'Linux/xdp.c'
endif

if have_netmap != 0
	sources += 'netmap.c'
endif
